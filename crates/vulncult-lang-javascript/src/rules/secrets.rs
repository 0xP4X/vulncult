//! Secrets detection rules for JavaScript/TypeScript

use vulncult_rules::{Rule, Severity, Finding, RuleContext};
use vulncult_config::Language;
use vulncult_core::{ParsedFile, Range};
use tree_sitter::{Query, QueryCursor, Node};
use streaming_iterator::StreamingIterator;
use regex::Regex;
use lazy_static::lazy_static;

/// JS-SECRETS-001: Hardcoded API keys / tokens
pub const JS_SECRETS_001: Rule = Rule {
    id: "JS-SECRETS-001",
    title: "Hardcoded API key / token",
    severity: Severity::Critical,
    languages: &[Language::JavaScript, Language::TypeScript],
    tags: &["secrets", "owasp:a07", "cwe:798"],
    matcher: |file, _| find_api_key(file),
};

/// JS-SECRETS-002: Hardcoded AWS credentials
pub const JS_SECRETS_002: Rule = Rule {
    id: "JS-SECRETS-002",
    title: "Hardcoded AWS credentials",
    severity: Severity::Critical,
    languages: &[Language::JavaScript, Language::TypeScript],
    tags: &["secrets", "owasp:a07", "cwe:798", "aws"],
    matcher: |file, _| find_aws_credentials(file),
};

/// JS-SECRETS-003: Hardcoded database connection strings
pub const JS_SECRETS_003: Rule = Rule {
    id: "JS-SECRETS-003",
    title: "Hardcoded database connection string",
    severity: Severity::Critical,
    languages: &[Language::JavaScript, Language::TypeScript],
    tags: &["secrets", "owasp:a07", "cwe:798", "database"],
    matcher: |file, _| find_db_connection_string(file),
};

lazy_static! {
    static ref API_KEY_PATTERNS: Vec<(&'static str, Regex)> = vec![
        ("generic_api_key", Regex::new(r#"(?i)(api[_-]?key|apikey)\s*[:=]\s*["'][a-zA-Z0-9_\-]{20,}["']"#).unwrap()),
        ("github_token", Regex::new(r#"gh[ps]_[a-zA-Z0-9]{36,}"#).unwrap()),
        ("gitlab_token", Regex::new(r#"glpat-[a-zA-Z0-9_\-]{20,}"#).unwrap()),
        ("npm_token", Regex::new(r#"npm_[a-zA-Z0-9]{36,}"#).unwrap()),
        ("slack_token", Regex::new(r#"xox[baprs]-[a-zA-Z0-9]{10,}"#).unwrap()),
        ("stripe_key", Regex::new(r#"sk_live_[a-zA-Z0-9]{24,}"#).unwrap()),
        ("sendgrid_key", Regex::new(r#"SG\.[a-zA-Z0-9_\-]{22,}"#).unwrap()),
        ("twilio_sid", Regex::new(r#"AC[a-f0-9]{32}"#).unwrap()),
        ("twilio_token", Regex::new(r#"(?i)twilio[_-]?auth[_-]?token\s*[:=]\s*["'][a-zA-Z0-9]{32,}["']"#).unwrap()),
        ("sendgrid_api", Regex::new(r#"(?i)sendgrid[_-]?api[_-]?key\s*[:=]\s*["']SG\.[a-zA-Z0-9_\-]{22,}"#).unwrap()),
        ("jwt_secret", Regex::new(r#"(?i)jwt[_-]?secret\s*[:=]\s*["'][a-zA-Z0-9_\-]{20,}["']"#).unwrap()),
    ];

    static ref AWS_PATTERNS: Vec<(&'static str, Regex)> = vec![
        ("aws_access_key", Regex::new(r#"(?i)aws[_-]?access[_-]?key[_-]?id\s*[:=]\s*["']AKIA[a-zA-Z0-9]{16}["']"#).unwrap()),
        ("aws_secret_key", Regex::new(r#"(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*["'][a-zA-Z0-9/+=]{40}["']"#).unwrap()),
        ("aws_session_token", Regex::new(r#"(?i)aws[_-]?session[_-]?token\s*[:=]\s*["']Fwo[a-zA-Z0-9/+=]{50,}["']"#).unwrap()),
    ];

    static ref DB_CONNECTION_PATTERNS: Vec<(&'static str, Regex)> = vec![
        ("mongodb", Regex::new(r#"mongodb(?:\+srv)?://[^:\s]+:[^@\s]+@[^/\s]+"#).unwrap()),
        ("postgres", Regex::new(r#"postgres(?:ql)?://[^:\s]+:[^@\s]+@[^/\s]+"#).unwrap()),
        ("mysql", Regex::new(r#"mysql://[^:\s]+:[^@\s]+@[^/\s]+"#).unwrap()),
        ("redis", Regex::new(r#"redis://(?::[^@\s]+@)?[^/\s]+"#).unwrap()),
        ("redis_password", Regex::new(r#"(?i)redis[_-]?password\s*[:=]\s*["'][^"']{8,}["']"#).unwrap()),
    ];
}

/// Find hardcoded API keys and tokens
fn find_api_key(file: &ParsedFile) -> Option<Finding> {
    let source = file.source.as_bytes();
    let tree = &file.tree;
    let root = tree.root_node();

    // Use regex on full source for quick detection
    for (name, pattern) in API_KEY_PATTERNS.iter() {
        if let Some(mat) = pattern.find(&file.source) {
            let start = mat.start();
            let end = mat.end();
            if let (Some(start_pos), Some(end_pos)) = (point_from_byte(&file.tree, start), point_from_byte(&file.tree, end)) {
                let range = Range {
                    start_line: start_pos.row + 1,
                    start_col: start_pos.column + 1,
                    end_line: end_pos.row + 1,
                    end_col: end_pos.column + 1,
                };
                let snippet = file.source[start..end.min(start + 100)].to_string();
                return Some(Finding {
                    rule_id: "JS-SECRETS-001".into(),
                    file: file.path.clone(),
                    range,
                    severity: Severity::Critical,
                    message: format!("Hardcoded API key/token detected ({})", name),
                    snippet,
                    remediation: "Move secrets to environment variables or a secret manager. Use a .env file (not committed) or a secret manager like HashiCorp Vault, AWS Secrets Manager, or GitHub Secrets.".into(),
                });
            }
        }
    }
    None
}

/// Find hardcoded AWS credentials
fn find_aws_credentials(file: &ParsedFile) -> Option<Finding> {
    for (name, pattern) in AWS_PATTERNS.iter() {
        if let Some(mat) = pattern.find(&file.source) {
            let start = mat.start();
            let end = mat.end();
            if let (Some(start_pos), Some(end_pos)) = (point_from_byte(&file.tree, start), point_from_byte(&file.tree, end)) {
                let range = Range {
                    start_line: start_pos.row + 1,
                    start_col: start_pos.column + 1,
                    end_line: end_pos.row + 1,
                    end_col: end_pos.column + 1,
                };
                let snippet = file.source[start..end.min(start + 100)].to_string();
                return Some(Finding {
                    rule_id: "JS-SECRETS-002".into(),
                    file: file.path.clone(),
                    range,
                    severity: Severity::Critical,
                    message: format!("Hardcoded AWS credential detected ({})", name),
                    snippet,
                    remediation: "Use AWS IAM roles, IAM users with least privilege, or AWS Secrets Manager. Never commit AWS credentials to source control.".into(),
                });
            }
        }
    }
    None
}

/// Find hardcoded database connection strings
fn find_db_connection_string(file: &ParsedFile) -> Option<Finding> {
    for (name, pattern) in DB_CONNECTION_PATTERNS.iter() {
        if let Some(mat) = pattern.find(&file.source) {
            let start = mat.start();
            let end = mat.end();
            if let (Some(start_pos), Some(end_pos)) = (point_from_byte(&file.tree, start), point_from_byte(&file.tree, end)) {
                let range = Range {
                    start_line: start_pos.row + 1,
                    start_col: start_pos.column + 1,
                    end_line: end_pos.row + 1,
                    end_col: end_pos.column + 1,
                };
                let snippet = file.source[start..end.min(start + 100)].to_string();
                return Some(Finding {
                    rule_id: "JS-SECRETS-003".into(),
                    file: file.path.clone(),
                    range,
                    severity: Severity::Critical,
                    message: format!("Hardcoded database connection string detected ({})", name),
                    snippet,
                    remediation: "Move database credentials to environment variables or a secret manager. Use connection pooling with IAM authentication where possible (AWS RDS IAM, GCP Cloud SQL Auth Proxy).".into(),
                });
            }
        }
    }
    None
}

/// Convert byte offset to tree-sitter Point
fn point_from_byte(tree: &tree_sitter::Tree, byte: usize) -> Option<tree_sitter::Point> {
    let root = tree.root_node();
    fn find_point(node: Node, target_byte: usize) -> Option<tree_sitter::Point> {
        if node.start_byte() <= target_byte && node.end_byte() >= target_byte {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if let Some(point) = find_point(child, target_byte) {
                    return Some(point);
                }
            }
            return Some(node.start_position());
        }
        None
    }
    find_point(root, byte)
}