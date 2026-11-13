//! Parser infrastructure for different languages.

use vulncult_config::Language;
use std::path::PathBuf;

/// Parsed representation of a source file.
#[derive(Debug, Clone)]
pub struct ParsedFile {
    pub tree: String, // placeholder for tree-sitter Tree
    pub language: Language,
    pub source: String,
}

/// Parse a file using the appropriate parser for its language.
pub fn parse_file(entry: &crate::discovery::FileEntry) -> anyhow::Result<ParsedFile> {
    let source = std::fs::read_to_string(&entry.path)?;
    // TODO: Use tree-sitter parsers per language
    Ok(ParsedFile {
        tree: String::new(),
        language: entry.language,
        source,
    })
}