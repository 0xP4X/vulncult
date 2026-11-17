# Task 4 Review Package

## Brief: .superpowers/sdd/task-4-brief.md
## Report: .superpowers/sdd/task-4-report.md
## Diff: git diff 61a58f4..3fc1332 -- crates/vulncult-core

## Global Constraints (binding):
- Rust MSRV: 1.75+
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)

## Spec Requirements from Plan:
- `discover_files(config: &Config, root: &Path) -> Result<Vec<FileEntry>>`
- `FileEntry { path: PathBuf, language: Language, size: u64 }`
- `Language { Rust, JavaScript, TypeScript, Python }`
- Uses `ignore` crate (respects .gitignore)
- Filters by include/exclude glob patterns
- Detects language by extension
- Filters by max_file_size

## Test Evidence:
```
running 3 tests
test respects_include_patterns ... ok
test discovers_rust_and_js_files_respects_gitignore ... ok
test respects_max_file_size ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
```