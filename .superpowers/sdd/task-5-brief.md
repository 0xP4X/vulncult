# Task 5: Tree-sitter Infrastructure + Language Dispatcher

## Context
Fifth task of the VulnCult CLI SAST scanner. Implements tree-sitter parser pool with per-language parser cache and parse_file function.

## Requirements (verbatim from plan)

### Files to Create/Update:
- `crates/vulncult-core/Cargo.toml` (add tree-sitter, tree-sitter-rust, tree-sitter-javascript, tree-sitter-typescript, tree-sitter-python deps)
- `crates/vulncult-core/src/parser.rs` (replace stub with full implementation)
- `crates/vulncult-core/src/lib.rs` (re-export parser functions)
- `crates/vulncult-core/tests/parser.rs`

### Interfaces to Produce:
- `get_parser(lang: Language) -> &'static Parser` (per-language parser cache via OnceLock)
- `parse_file(entry: &FileEntry) -> Result<ParsedFile>`
- `ParsedFile { tree: Tree, language: Language, source: String }`

### Exact Code from Plan:

**Parser Infrastructure (verbatim):**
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
        Language::Rust => RUST_PARSER.get_or_init(|| { 
            let mut p = Parser::new(); 
            p.set_language(&tree_sitter_rust::LANGUAGE.into()).unwrap(); 
            p 
        }),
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

### Test (verbatim from plan):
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

## Global Constraints (from plan)
- Rust MSRV: 1.75+
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)

## Report File
Write your full report to: `.superpowers/sdd/task-5-report.md`

## Deliverables
1. All files created/updated per the brief
2. Test passes: `cargo test -p vulncult-core parses_rust_file`
3. Commit with message: `feat: tree-sitter parser infrastructure`
4. Report file with: status, commits, test summary, any concerns
