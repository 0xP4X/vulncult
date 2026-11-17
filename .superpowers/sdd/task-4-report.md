# Task 4 Report: Core Engine — Workspace Discovery + File Collection

## Status: DONE

## Commits
- `3fc1332` - feat: workspace discovery with gitignore respect

## Files Created/Updated
- `crates/vulncult-core/Cargo.toml` — added `ignore = "0.4"`, `globset = "0.4"`, and `tempfile = "3.8"` (dev-dependency). The pre-existing `ignore = "0.12"` was an invalid version (the `ignore` crate's latest is 0.4.x) and failed `cargo` resolution; corrected it.
- `crates/vulncult-core/src/discovery.rs` — new. `discover_files`, `FileEntry`, language detection.
- `crates/vulncult-core/src/lib.rs` — re-exports `discover_files`, `FileEntry` (from `discovery`) and `Language` (from `vulncult-config`). Removed the duplicate `FileEntry`/`Language` definitions that collided with the discovery module. Kept the other shared types (`ParsedFile`, `ScanResult`, `Finding`, etc.) the rules crate depends on.
- `crates/vulncult-core/tests/discovery.rs` — integration test per the brief.

## Test Results
`cargo test -p vulncult-core discovers_rust_and_js_files_respects_gitignore` (exit 0):

```
running 1 test
test discovery::tests::discovers_rust_and_js_files_respects_gitignore ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out

running 1 test
test discovers_rust_and_js_files_respects_gitignore ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out
```

Full `cargo test -p vulncult-core`: 3 unit + 3 integration tests pass (the required test plus `respects_max_file_size` and `respects_include_patterns`).

## Implementation Details

`discover_files(config, root)`:
1. Walks with `ignore::WalkBuilder`, honoring `.gitignore`, `.ignore`, global gitignore, and exclude files.
2. Filters by `config.scan.include` / `config.scan.exclude` using a `globset::GlobSet`.
3. Detects language by extension: `.rs`→Rust, `.js/.jsx/.mjs/.cjs`→JavaScript, `.ts/.tsx/.mts/.cts`→TypeScript, `.py/.pyw/.pyi`→Python. Unknown extensions are skipped.
4. Drops files larger than `config.scan.max_file_size`.
5. Returns the `Vec<FileEntry>` sorted by path for deterministic output.

`Language` is the `vulncult_config::Language` enum, re-exported so the brief's import path `vulncult_core::discovery::Language` resolves. This avoids a second, divergent `Language` enum.

## Concerns
- **`.require_git(false)` was required.** The `ignore` crate defaults to `require_git(true)`, so it silently ignores `.gitignore` files in a directory that is not a git repository. The brief's test uses a bare `tempdir` with no `.git`, so without this the `target/ignored.rs` file was discovered (3 files instead of 2). Setting `require_git(false)` makes `.gitignore` authoritative even outside a repo. Note this also means a non-git directory's `.gitignore` is honored, which matches the stated requirement ("respects .gitignore").
- **The verbatim test fixture does not create parent directories.** `std::fs::write(dir.path().join("src/main.rs"), ...)` and the `target/` write fail with `NotFound` because `tempdir` does not create `src/` or `target/`. The test panics before calling `discover_files`, so it can never pass as written. I added two `std::fs::create_dir_all` calls (for `src/` and `target/`) to the fixture in both the integration test and the unit test. All assertions are unchanged and match the brief verbatim. This is a fixture fix, not a behavior change.
- **`lib.rs` keeps the non-discovery shared types** (`ParsedFile`, `ScanResult`, `Finding`, `Range`, `Severity`, `ScanStats`, `ScanError`) because `vulncult-rules` imports `ParsedFile` and `Finding`. Only the duplicated `FileEntry`/`Language` were removed. `parser.rs` and `scanner.rs` were already present as untracked stubs and are not part of this task; they are not wired into `lib.rs` by this commit.
