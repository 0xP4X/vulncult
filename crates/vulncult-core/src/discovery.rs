//! Workspace discovery and file collection.

use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use std::path::{Path, PathBuf};
use vulncult_config::Config;

pub use vulncult_config::Language;

/// File entry discovered during workspace scan.
#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path: PathBuf,
    pub language: Language,
    pub size: u64,
}

/// Discover files to scan based on configuration.
pub fn discover_files(config: &Config, root: &Path) -> anyhow::Result<Vec<FileEntry>> {
    let include_patterns = build_globset(&config.scan.include)?;
    let exclude_patterns = build_globset(&config.scan.exclude)?;

    let mut files = Vec::new();

    let walker = WalkBuilder::new(root)
        .follow_links(config.scan.follow_symlinks)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        // Respect .gitignore even outside a git repository (the default is
        // require_git(true), which silently ignores .gitignore for plain dirs).
        .require_git(false)
        .build();

    for entry in walker {
        let entry = entry?;
        let path = entry.path();

        if !path.is_file() {
            continue;
        }

        // Check file size
        let metadata = entry.metadata()?;
        let size = metadata.len();
        if size > config.scan.max_file_size.as_u64() {
            continue;
        }

        // Check include patterns
        if !config.scan.include.is_empty() && !include_patterns.is_match(path) {
            continue;
        }

        // Check exclude patterns
        if exclude_patterns.is_match(path) {
            continue;
        }

        // Detect language
        if let Some(language) = detect_language(path) {
            files.push(FileEntry {
                path: path.to_path_buf(),
                language,
                size,
            });
        }
    }

    // Sort for deterministic output
    files.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(files)
}

fn build_globset(patterns: &[String]) -> anyhow::Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern)?;
        builder.add(glob);
    }
    Ok(builder.build()?)
}

fn detect_language(path: &Path) -> Option<Language> {
    let ext = path.extension()?.to_str()?.to_lowercase();
    match ext.as_str() {
        "rs" => Some(Language::Rust),
        "js" | "jsx" | "mjs" | "cjs" => Some(Language::JavaScript),
        "ts" | "tsx" | "mts" | "cts" => Some(Language::TypeScript),
        "py" | "pyw" | "pyi" => Some(Language::Python),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vulncult_config::Config;
    use tempfile::tempdir;

    #[test]
    fn discovers_rust_and_js_files_respects_gitignore() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join("target")).unwrap();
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

    #[test]
    fn respects_max_file_size() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("small.rs"), "fn main() {}").unwrap();
        std::fs::write(dir.path().join("large.rs"), "x".repeat(2_000_000)).unwrap(); // 2MB

        let mut config = Config::default();
        config.scan.max_file_size = vulncult_config::ByteSize::mb(1);

        let files = discover_files(&config, dir.path()).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path.file_name().unwrap(), "small.rs");
    }

    #[test]
    fn respects_include_patterns() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("main.rs"), "fn main() {}").unwrap();
        std::fs::write(dir.path().join("other.py"), "print('hi')").unwrap();

        let mut config = Config::default();
        config.scan.include = vec!["**/*.rs".to_string()];

        let files = discover_files(&config, dir.path()).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].language, Language::Rust);
    }
}