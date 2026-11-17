Spec compliance: ✅
- [discover_files function]: met - implemented in crates/vulncult-core/src/discovery.rs with full logic
- [FileEntry struct]: met - path, language, size fields
- [Language enum]: met - re-exported from vulncult-config (Rust, JavaScript, TypeScript, Python)
- [ignore crate for gitignore]: met - WalkBuilder with git_ignore, git_global, git_exclude
- [globset for include/exclude]: met - GlobSetBuilder with include/exclude patterns
- [Language detection by extension]: met - rs, js/jsx/mjs/cjs, ts/tsx/mts/cts, py/pyw/pyi
- [max_file_size filter]: met - filters files larger than config.scan.max_file_size
- [Sorted output]: met - files sorted by path for deterministic output

Test Evidence:
```
running 3 tests
test respects_include_patterns ... ok
test discovers_rust_and_js_files_respects_gitignore ... ok
test respects_max_file_size ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
```

Task quality: Approved
- Clean separation of concerns (discovery.rs for file collection, parser.rs for parsing, scanner.rs for orchestration)
- Proper error handling with anyhow Context
- Uses standard crates (ignore, globset) for well-tested gitignore/glob behavior
- No unused code

Overall: PASS