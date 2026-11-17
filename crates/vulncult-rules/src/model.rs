//! Rule definitions and finding types.

use vulncult_config::{Language, RulesConfig, Severity};
use vulncult_core::{ParsedFile, Finding as CoreFinding, Range};
use std::path::PathBuf;

/// A rule that can be matched against parsed source files.
#[derive(Clone)]
pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub languages: &'static [Language],
    pub tags: &'static [&'static str],
    pub matcher: fn(&ParsedFile, &RuleContext) -> Option<Finding>,
}

/// Context passed to rule matchers, including config for disable/override logic.
pub struct RuleContext {
    pub config: RulesConfig,
}

/// A finding produced by a rule match.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub file: PathBuf,
    pub range: Range,
    pub severity: Severity,
    pub message: String,
    pub snippet: String,
    pub remediation: String,
}

impl From<Finding> for CoreFinding {
    fn from(f: Finding) -> Self {
        CoreFinding {
            rule_id: f.rule_id,
            file: f.file,
            range: f.range,
            severity: f.severity,
            message: f.message,
            snippet: f.snippet,
            remediation: f.remediation,
        }
    }
}