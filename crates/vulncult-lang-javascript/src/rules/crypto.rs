//! Crypto weakness rules for JavaScript/TypeScript

use vulncult_rules::{Rule, Severity, Finding, RuleContext};
use vulncult_config::Language;
use vulncult_core::{ParsedFile, Range};
use tree_sitter::{Query, QueryCursor, Node};
use streaming_iterator::StreamingIterator;
use regex::Regex;
use lazy_static::lazy_static;

/// JS-CRYPTO-001: Weak cryptographic algorithms (MD5, SHA1, DES)
pub const JS_CRYPTO_001: Rule = Rule {
    id: "JS-CRYPTO-001",
    title: "Weak cryptographic algorithm (MD5, SHA1, DES)",
    severity: Severity::High,
    languages: &[Language::JavaScript, Language::TypeScript],
    tags: &["crypto", "owasp:a02", "cwe:327"],
    matcher: |file, _| find_weak_crypto(file),
};

/// JS-CRYPTO-002: Insecure random number generation (Math.random)
pub const JS_CRYPTO_002: Rule = Rule {
    id: "JS-CRYPTO-002",
    title: "Insecure random number generation (Math.random)",
    severity: Severity::High,
    languages: &[Language::JavaScript, Language::TypeScript],
    tags: &["crypto", "owasp:a02", "cwe:338"],
    matcher: |file, _| find_insecure_random(file),
};

/// JS-CRYPTO-003: Hardcoded cryptographic keys
pub const JS_CRYPTO_003: Rule = Rule {
    id: "JS-CRYPTO-003",
    title: "Hardcoded cryptographic key",
    severity: Severity::High,
    languages: &[Language::JavaScript, Language::TypeScript],
    tags: &["crypto", "owasp:a02", "cwe:798"],
    matcher: |file, _| find_hardcoded_key(file),
};

lazy_static! {
    static ref WEAK_CRYPTO_PATTERNS: Vec<(&'static str, Regex)> = vec![
        ("md5", Regex::new(r#"(?i)(?:crypto|forge|md5)\.(?:createhash|md5)\s*\("#).unwrap()),
        ("sha1", Regex::new(r#"(?i)(?:crypto|forge)\.(?:createhash|sha1)\s*\("#).unwrap()),
        ("des", Regex::new(r#"(?i)(?:crypto|forge)\.(?:createdecipher|createcipher|des)"#).unwrap()),
        ("rc4", Regex::new(r#"(?i)(?:crypto|forge)\.(?:createdecipher|createcipher|rc4)"#).unwrap()),
        ("crypto_md5", Regex::new(r#"crypto\.createHash\s*\(\s*['\"]md5['\"]"#).unwrap()),
        ("crypto_sha1", Regex::new(r#"crypto\.createHash\s*\(\s*['\"]sha1['\"]"#).unwrap()),
        ("node_crypto_md5", Regex::new(r#"require\s*\(\s*['\"]crypto['\"]\s*\)\.createHash\s*\(\s*['\"]md5['\"]"#).unwrap()),
        ("node_crypto_sha1", Regex::new(r#"require\s*\(\s*['\"]crypto['\"]\s*\)\.createHash\s*\(\s*['\"]sha1['\"]"#).unwrap()),
        ("subtle_md5", Regex::new(r#"crypto\.subtle\.digest\s*\(\s*['\"]md5['\"]"#).unwrap()),
        ("subtle_sha1", Regex::new(r#"crypto\.subtle\.digest\s*\(\s*['\"]sha-?1['\"]"#).unwrap()),
    ];

    static ref INSECURE_RANDOM_PATTERNS: Vec<Regex> = vec![
        Regex::new(r#"Math\.random\s*\(\s*\)"#).unwrap(),
        Regex::new(r#"Math\.random\s*\(\s*\d+\s*\)"#).unwrap(),
    ];

    static ref HARDCODED_KEY_PATTERNS: Vec<(&'static str, Regex)> = vec![
        ("private_key", Regex::new(r#"(?i)(private[_-]?key|privatekey)\s*[:=]\s*["'][a-zA-Z0-9+/=]{40,}["']"#).unwrap()),
        ("secret_key", Regex::new(r#"(?i)(secret[_-]?key|secretkey)\s*[:=]\s*["'][a-zA-Z0-9+/=]{20,}["']"#).unwrap()),
        ("encryption_key", Regex::new(r#"(?i)(encryption[_-]?key|encryptionkey)\s*[:=]\s*["'][a-zA-Z0-9+/=]{20,}["']"#).unwrap()),
        ("aes_key", Regex::new(r#"(?i)aes[_-]?key\s*[:=]\s*["'][a-zA-Z0-9+/=]{32,}["']"#).unwrap()),
        ("rsa_private", Regex::new(r#"-----BEGIN (?:RSA|EC|OPENSSH) PRIVATE KEY-----"#).unwrap()),
        ("ssh_private", Regex::new(r#"-----BEGIN OPENSSH PRIVATE KEY-----"#).unwrap()),
    ];
}

/// Find weak cryptographic algorithms
fn find_weak_crypto(file: &ParsedFile) -> Option<Finding> {
    for (name, pattern) in WEAK_CRYPTO_PATTERNS.iter() {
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
                    rule_id: "JS-CRYPTO-001".into(),
                    file: file.path.clone(),
                    range,
                    severity: Severity::High,
                    message: format!("Weak cryptographic algorithm detected ({})", name),
                    snippet,
                    remediation: "Use strong algorithms: AES-GCM, ChaCha20-Poly1305 for encryption; SHA-256, SHA-3, BLAKE2 for hashing; ECDSA/EdDSA for signatures. Avoid MD5, SHA1, DES, RC4.".into(),
                });
            }
        }
    }
    None
}

/// Find insecure random number generation
fn find_insecure_random(file: &ParsedFile) -> Option<Finding> {
    for pattern in INSECURE_RANDOM_PATTERNS.iter() {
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
                    rule_id: "JS-CRYPTO-002".into(),
                    file: file.path.clone(),
                    range,
                    severity: Severity::High,
                    message: "Insecure random number generation (Math.random)".into(),
                    snippet,
                    remediation: "Use crypto.getRandomValues() (Web) or crypto.randomBytes() (Node.js) for cryptographic randomness. Math.random() is not cryptographically secure.".into(),
                });
            }
        }
    }
    None
}

/// Find hardcoded cryptographic keys
fn find_hardcoded_key(file: &ParsedFile) -> Option<Finding> {
    for (name, pattern) in HARDCODED_KEY_PATTERNS.iter() {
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
                    rule_id: "JS-CRYPTO-003".into(),
                    file: file.path.clone(),
                    range,
                    severity: Severity::High,
                    message: format!("Hardcoded cryptographic key detected ({})", name),
                    snippet,
                    remediation: "Move keys to environment variables or a key management system (AWS KMS, HashiCorp Vault, Azure Key Vault). Never commit private keys to source control.".into(),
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