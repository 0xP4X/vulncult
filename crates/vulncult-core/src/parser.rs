//! Tree-sitter parser infrastructure for different languages.

use std::path::PathBuf;
use std::sync::OnceLock;
use tree_sitter::{Parser, Tree};
use vulncult_config::Language;

/// Parsed representation of a source file.
#[derive(Debug, Clone)]
pub struct ParsedFile {
    pub tree: Tree,
    pub language: Language,
    pub source: String,
    pub path: PathBuf,
}

// Per-language parser caches (thread-safe, initialized once)
static RUST_PARSER: OnceLock<Parser> = OnceLock::new();
static JS_PARSER: OnceLock<Parser> = OnceLock::new();
static TS_PARSER: OnceLock<Parser> = OnceLock::new();
static PY_PARSER: OnceLock<Parser> = OnceLock::new();

/// Get a parser for the given language (initialized on first use).
pub fn get_parser(lang: Language) -> &'static Parser {
    match lang {
        Language::Rust => RUST_PARSER.get_or_init(|| {
            let mut p = Parser::new();
            p.set_language(&tree_sitter_rust::LANGUAGE.into()).unwrap();
            p
        }),
        Language::JavaScript => JS_PARSER.get_or_init(|| {
            let mut p = Parser::new();
            p.set_language(&tree_sitter_javascript::LANGUAGE.into()).unwrap();
            p
        }),
        Language::TypeScript => TS_PARSER.get_or_init(|| {
            let mut p = Parser::new();
            p.set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()).unwrap();
            p
        }),
        Language::Python => PY_PARSER.get_or_init(|| {
            let mut p = Parser::new();
            p.set_language(&tree_sitter_python::LANGUAGE.into()).unwrap();
            p
        }),
    }
}

/// Parse a file using the appropriate parser for its language.
pub fn parse_file(entry: &crate::discovery::FileEntry) -> anyhow::Result<ParsedFile> {
    let source = std::fs::read_to_string(&entry.path)?;
    let mut parser = create_parser(entry.language);
    let tree = parser.parse(&source, None).ok_or_else(|| anyhow::anyhow!("parse failed"))?;
    Ok(ParsedFile {
        tree,
        language: entry.language,
        source,
        path: entry.path.clone(),
    })
}

/// Create a new parser for the given language.
fn create_parser(lang: Language) -> Parser {
    let mut parser = Parser::new();
    match lang {
        Language::Rust => parser.set_language(&tree_sitter_rust::LANGUAGE.into()).unwrap(),
        Language::JavaScript => parser.set_language(&tree_sitter_javascript::LANGUAGE.into()).unwrap(),
        Language::TypeScript => parser.set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()).unwrap(),
        Language::Python => parser.set_language(&tree_sitter_python::LANGUAGE.into()).unwrap(),
    }
    parser
}

#[cfg(test)]
mod tests {
    use super::*;
    use vulncult_config::Config;
    use tempfile::tempdir;

    #[test]
    fn parses_rust_file() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("test.rs"), "fn main() { let x = 1; }").unwrap();
        let config = Config::default();
        let files = crate::discovery::discover_files(&config, dir.path()).unwrap();
        let parsed = parse_file(&files[0]).unwrap();
        assert_eq!(parsed.language, Language::Rust);
        assert!(parsed.tree.root_node().child_count() > 0);
    }

    #[test]
    fn parses_js_file() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("test.js"), "function foo() { return 42; }").unwrap();
        let config = Config::default();
        let files = crate::discovery::discover_files(&config, dir.path()).unwrap();
        let parsed = parse_file(&files[0]).unwrap();
        assert_eq!(parsed.language, Language::JavaScript);
        assert!(parsed.tree.root_node().child_count() > 0);
    }

    #[test]
    fn parses_ts_file() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("test.ts"), "function foo(): number { return 42; }").unwrap();
        let config = Config::default();
        let files = crate::discovery::discover_files(&config, dir.path()).unwrap();
        let parsed = parse_file(&files[0]).unwrap();
        assert_eq!(parsed.language, Language::TypeScript);
        assert!(parsed.tree.root_node().child_count() > 0);
    }

    #[test]
    fn parses_python_file() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("test.py"), "def foo() -> int:\n    return 42").unwrap();
        let config = Config::default();
        let files = crate::discovery::discover_files(&config, dir.path()).unwrap();
        let parsed = parse_file(&files[0]).unwrap();
        assert_eq!(parsed.language, Language::Python);
        assert!(parsed.tree.root_node().child_count() > 0);
    }
}