# Task 4: Core Engine - Workspace Discovery + File Collection

## Context
Fourth task of the VulnCult CLI SAST scanner. Implements file discovery with ignore crate (respects .gitignore), language detection, and file filtering.

## Requirements (verbatim from plan)

### Files to Create/Update:
- `crates/vulncult-core/Cargo.toml` (add ignore, globset deps)
- `crates/vulncult-core/src/discovery.rs` (new file - main implementation)
- `crates/vulncult-core/src/lib.rs` (re-export discovery functions)
- `crates/vulncult-core/tests/discovery.rs`

### Interfaces to Produce:
- `discover_files(config: &Config, root: &Path) -> Result<Vec<FileEntry>>`
- `FileEntry { path: PathBuf, language: Language, size: u64 }`
- `Language { Rust, JavaScript, TypeScript, Python }` (already in config)

### Exact Code from Plan:

**Discovery (verbatim):**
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

### Test (verbatim from plan):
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

## Global Constraints (from plan)
- Rust MSRV: 1.75+
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)

## Report File
Write your full report to: `.superpowers/sdd/task-4-report.md`

## Deliverables
1. All files created/updated per the brief
2. Test passes: `cargo test -p vulncult-core discovers_rust_and_js_files_respects_gitignore`
3. Commit with message: `feat: workspace discovery with gitignore respect`
4. Report file with: status, commits, test summary, any concerns
