// Minimal core crate stub
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path: PathBuf,
    pub language: Language,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct ParsedFile {
    pub tree: String, // placeholder
    pub language: Language,
    pub source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language { Rust, JavaScript, TypeScript, Python }

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub findings: Vec<Finding>,
    pub stats: ScanStats,
    pub errors: Vec<ScanError>,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    pub file: PathBuf,
    pub range: Range,
    pub severity: Severity,
    pub message: String,
    pub snippet: String,
    pub remediation: String,
}

#[derive(Debug, Clone)]
pub struct Range {
    pub start_line: usize,
    pub start_col: usize,
    pub end_line: usize,
    pub end_col: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity { Critical, High, Medium, Low, Info }

#[derive(Debug, Clone)]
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