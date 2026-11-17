//! Secrets detection rules for Rust

use vulncult_rules::{Rule, Severity, Finding, RuleContext};
use vulncult_config::Language;
use vulncult_core::{ParsedFile, PathBuf, Range};
use regex::Regex;
use lazy_static::lazy_static;

// RUST-SECRETS-001: AWS keys
pub const RUST_SECRETS_001: Rule = Rule {
    id: "RUST-SECRETS-001",
    title: "AWS credentials exposed",
    severity: Severity::Critical,
    languages: &[Language::Rust],
    tags: &["secrets", "owasp:a02", "cwe:798"],
    matcher: |file, _| find_aws_keys(file),
};

// RUST-SECRETS-002: GitHub tokens
pub const RUST_SECRETS_002: Rule = Rule {
    id: "RUST-SECRETS-002",
    title: "GitHub token exposed",
    severity: Severity::Critical,
    languages: &[Language::Rust],
    tags: &["secrets", "owasp:a02", "cwe:798"],
    matcher: |file, _| find_github_tokens(file),
};

// RUST-SECRETS-003: Generic high-entropy strings + context
pub const RUST_SECRETS_003: Rule = Rule {
    id: "RUST-SECRETS-003",
    title: "Generic secret/API key exposed",
    severity: Severity::High,
    languages: &[Language::Rust],
    tags: &["secrets", "owasp:a02", "cwe:798"],
    matcher: |file, _| find_generic_secrets(file),
};

// --- Regex patterns ---

/// AWS key patterns
const AWS_ACCESS_KEY_PATTERN: &str = "AKIA[0-9A-Z]{16}";
const AWS_SECRET_KEY_PATTERN: &str = "[A-Za-z0-9/+=]{40}";

/// GitHub token patterns
const GITHUB_TOKEN_PATTERNS: &[&str] = &[
    "ghp_[A-Za-z0-9]{36}",
    "ghs_[A-Za-z0-9]{36}",
    "gho_[A-Za-z0-9]{40}",
    "ghr_[A-Za-z0-9]{40}",
    "ghu_[A-Za-z0-9]{25}",
];

/// Generic secret patterns (pattern, description)
const GENERIC_SECRET_PATTERNS: &[(&str, &str)] = &[
    ("sk_live_[A-Za-z0-9]{24,}", "Stripe live secret key"),
    ("sk_test_[A-Za-z0-9]{24,}", "Stripe test secret key"),
    ("xox[baprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    ("-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----", "Private key"),
    ("(?i)password\\s*[:=]\\s*[\"'][^\"']{8,}[\"']", "Hardcoded password"),
    ("(?i)api[_-]?key\\s*[:=]\\s*[\"'][A-Za-z0-9_\\-]{20,}[\"']", "API key"),
    ("(?i)secret[_-]?key\\s*[:=]\\s*[\"'][A-Za-z0-9_\\-]{20,}[\"']", "Secret key"),
    ("postgresql://[^:]+:[^@\\s]{8,}@", "PostgreSQL connection string with password"),
    ("mongodb://[^:]+:[^@\\s]{8,}@", "MongoDB connection string with password"),
];

/// Check if string has high Shannon entropy
fn is_high_entropy(text: &str, min_len: usize) -> bool {
    if text.len() < min_len { return false; }
    let bytes = text.as_bytes();
    if bytes.len() < 20 { return false; }

    let mut freq = [0u32; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let entropy: f64 = freq.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum();
    entropy > 4.5
}

/// Compile all regex patterns once
lazy_static::lazy_static! {
    static ref AWS_ACCESS_KEY_REGEX: Regex = Regex::new(AWS_ACCESS_KEY_PATTERN).unwrap();
    static ref AWS_SECRET_KEY_REGEX: Regex = Regex::new(AWS_SECRET_KEY_PATTERN).unwrap();
    static ref GITHUB_TOKEN_REGEXES: Vec<Regex> = GITHUB_TOKEN_PATTERNS.iter()
        .map(|p| Regex::new(p).unwrap())
        .collect();
    static ref GENERIC_SECRET_REGEXES: Vec<(Regex, &'static str)> = GENERIC_SECRET_PATTERNS.iter()
        .map(|(p, d)| (Regex::new(p).unwrap(), *d))
        .collect();
}

fn find_aws_keys(file: &ParsedFile) -> Option<Finding> {
    let source = &file.source;

    // Check for AWS access key pattern
    for mat in AWS_ACCESS_KEY_REGEX.find_iter(source) {
        let range = byte_offset_to_range(source, mat.start(), mat.end());
        return Some(Finding {
            rule_id: "RUST-SECRETS-001".into(),
            file: file.path.clone(),
            range,
            severity: Severity::Critical,
            message: "AWS access key ID exposed".into(),
            snippet: source[mat.start()..mat.end().min(mat.start()+50)].into(),
            remediation: "Remove AWS credentials from source code. Use IAM roles, environment variables, or AWS Secrets Manager.".into(),
        });
    }

    for mat in AWS_SECRET_KEY_REGEX.find_iter(source) {
        let context_start = mat.start().saturating_sub(100);
        let context_end = (mat.end() + 100).min(source.len());
        let context = &source[context_start..context_end];
        if context.contains("aws") || context.contains("AWS") || context.contains("secret") {
            let range = byte_offset_to_range(source, mat.start(), mat.end());
            return Some(Finding {
                rule_id: "RUST-SECRETS-001".into(),
                file: file.path.clone(),
                range,
                severity: Severity::Critical,
                message: "AWS secret access key exposed".into(),
                snippet: source[mat.start()..mat.end().min(mat.start()+50)].into(),
                remediation: "Remove AWS credentials from source code. Use IAM roles, environment variables, or AWS Secrets Manager.".into(),
            });
        }
    }
    None
}

fn find_github_tokens(file: &ParsedFile) -> Option<Finding> {
    let source = &file.source;

    for regex in GITHUB_TOKEN_REGEXES.iter() {
        for mat in regex.find_iter(source) {
            let range = byte_offset_to_range(source, mat.start(), mat.end());
            return Some(Finding {
                rule_id: "RUST-SECRETS-002".into(),
                file: file.path.clone(),
                range,
                severity: Severity::Critical,
                message: "GitHub token exposed".into(),
                snippet: source[mat.start()..mat.end().min(mat.start()+50)].into(),
                remediation: "Remove GitHub tokens from source code. Use GitHub's token scanning, environment variables, or GitHub Actions secrets.".into(),
            });
        }
    }
    None
}

fn find_generic_secrets(file: &ParsedFile) -> Option<Finding> {
    let source = &file.source;

    for (regex, desc) in GENERIC_SECRET_REGEXES.iter() {
        for mat in regex.find_iter(source) {
            let matched = mat.as_str();
            if is_high_entropy(matched, 20) || desc.contains("PRIVATE KEY") || desc.contains("password") {
                let range = byte_offset_to_range(source, mat.start(), mat.end());
                return Some(Finding {
                    rule_id: "RUST-SECRETS-003".into(),
                    file: file.path.clone(),
                    range,
                    severity: Severity::High,
                    message: format!("{} exposed", desc),
                    snippet: source[mat.start()..mat.end().min(mat.start()+100)].into(),
                    remediation: "Remove secrets from source code. Use environment variables, secret managers, or configuration files not committed to VCS.".into(),
                });
            }
        }
    }
    None
}

/// Convert byte offset to Range
fn byte_offset_to_range(source: &str, start: usize, end: usize) -> Range {
    let mut line = 1;
    let mut col = 1;
    let mut start_line = 1;
    let mut start_col = 1;
    let mut end_line = 1;
    let mut end_col = 1;

    for (i, ch) in source.char_indices() {
        if i == start {
            start_line = line;
            start_col = col;
        }
        if i == end {
            end_line = line;
            end_col = col;
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }

    Range {
        start_line,
        start_col,
        end_line,
        end_col,
    }
}