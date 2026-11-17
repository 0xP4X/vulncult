//! VulnCult core scanning engine.

pub mod discovery;
pub mod parser;

pub use discovery::{discover_files, FileEntry};
pub use parser::parse_file;
pub use vulncult_config::Language;

pub use std::path::PathBuf;
use tree_sitter::Tree;

#[derive(Debug, Clone)]
pub struct ParsedFile {
    pub tree: Tree,
    pub language: Language,
    pub source: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub findings: Vec<Finding>,
    pub stats: ScanStats,
    pub errors: Vec<ScanError>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub file: PathBuf,
    pub range: Range,
    pub severity: vulncult_config::Severity,
    pub message: String,
    pub snippet: String,
    pub remediation: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Range {
    pub start_line: usize,
    pub start_col: usize,
    pub end_line: usize,
    pub end_col: usize,
}

pub use vulncult_config::Severity;

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ScanStats {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub parse_errors: usize,
    pub duration_ms: u64,
    pub rules_run: usize,
}

#[derive(Debug, Clone)]
pub struct ScanError {
    pub file: PathBuf,
    pub message: String,
}