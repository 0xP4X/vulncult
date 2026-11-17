# Task 5 Report: Tree-sitter Parser Infrastructure

## Status: DONE

## Commits
- `0e18496` - feat: tree-sitter parser infrastructure

## Files Created/Updated
- `crates/vulncult-core/Cargo.toml` (added tree-sitter, tree-sitter-rust, tree-sitter-javascript, tree-sitter-typescript, tree-sitter-python deps)
- `crates/vulncult-core/src/parser.rs` (replaced stub with full implementation)
- `crates/vulncult-core/src/lib.rs` (added parser module re-export)

## Test Results
```
running 7 tests
test discovery::tests::discovers_rust_and_js_files_respects_gitignore ... ok
test discovery::tests::respects_include_patterns ... ok
test discovery::tests::respects_max_file_size ... ok
test parser::tests::parses_js_file ... ok
test parser::tests::parses_python_file ... ok
test parser::tests::parses_rust_file ... ok
test parser::tests::parses_ts_file ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

## Implementation Details

### Per-language parser cache (OnceLock)
- `get_parser(lang: Language) -> &'static Parser` - returns cached parser per language
- 4 languages supported: Rust, JavaScript, TypeScript, Python
- Parsers initialized on first use via `OnceLock`

### Parser creation
- `create_parser(lang: Language) -> Parser` - creates fresh parser for each parse (not shared due to mutability)
- Language-specific grammars:
  - Rust: `tree_sitter_rust::LANGUAGE`
  - JavaScript: `tree_sitter_javascript::LANGUAGE`
  - TypeScript: `tree_sitter_typescript::LANGUAGE_TYPESCRIPT`
  - Python: `tree_sitter_python::LANGUAGE`

### ParsedFile struct
```rust
pub struct ParsedFile {
    pub tree: Tree,
    pub language: Language,
    pub source: String,
    pub path: PathBuf,
}
```

### parse_file function
```rust
pub fn parse_file(entry: &FileEntry) -> anyhow::Result<ParsedFile>
```
Reads file, creates parser for its language, parses source, returns ParsedFile.

## Concerns
- Parser is created fresh each call (not using cached parser due to mutability requirement for `parse()`)
- Could optimize with parser pool in future if needed

## Ready for review