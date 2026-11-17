//! Crypto weakness rules for Rust

use vulncult_rules::{Rule, Severity, Finding, RuleContext};
use vulncult_config::Language;
use vulncult_core::{ParsedFile, PathBuf, Range};
use tree_sitter::{Query, QueryCursor, Node};
use streaming_iterator::StreamingIterator;
use std::collections::HashSet;

// RUST-CRYPTO-001: Hardcoded cryptographic key
pub const RUST_CRYPTO_001: Rule = Rule {
    id: "RUST-CRYPTO-001",
    title: "Hardcoded cryptographic key",
    severity: Severity::High,
    languages: &[Language::Rust],
    tags: &["crypto", "owasp:a02", "cwe:798"],
    matcher: |file, _| find_hardcoded_key(file),
};

// RUST-CRYPTO-002: Weak cryptographic algorithm
pub const RUST_CRYPTO_002: Rule = Rule {
    id: "RUST-CRYPTO-002",
    title: "Weak cryptographic algorithm (DES, RC4, MD5, SHA1)",
    severity: Severity::High,
    languages: &[Language::Rust],
    tags: &["crypto", "owasp:a02", "cwe:327"],
    matcher: |file, _| find_weak_algorithm(file),
};

// RUST-CRYPTO-003: Static IV / nonce reuse
pub const RUST_CRYPTO_003: Rule = Rule {
    id: "RUST-CRYPTO-003",
    title: "Static IV / nonce reuse",
    severity: Severity::High,
    languages: &[Language::Rust],
    tags: &["crypto", "owasp:a02", "cwe:329"],
    matcher: |file, _| find_static_iv(file),
};

// RUST-CRYPTO-004: ECB mode usage
pub const RUST_CRYPTO_004: Rule = Rule {
    id: "RUST-CRYPTO-004",
    title: "ECB mode usage",
    severity: Severity::High,
    languages: &[Language::Rust],
    tags: &["crypto", "owasp:a02", "cwe:327"],
    matcher: |file, _| find_ecb_mode(file),
};

// RUST-CRYPTO-005: Insecure random
pub const RUST_CRYPTO_005: Rule = Rule {
    id: "RUST-CRYPTO-005",
    title: "Insecure random (thread_rng, OsRng without proper crate)",
    severity: Severity::Medium,
    languages: &[Language::Rust],
    tags: &["crypto", "owasp:a02", "cwe:338"],
    matcher: |file, _| find_insecure_random(file),
};

// --- Matcher functions ---

/// Check if a byte array literal has high entropy (likely a hardcoded key)
fn is_high_entropy(bytes: &[u8]) -> bool {
    if bytes.len() < 16 || bytes.len() > 64 {
        return false;
    }
    // Calculate Shannon entropy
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
    // High entropy threshold (close to 8 for random data)
    entropy > 7.0
}

/// Find hardcoded cryptographic keys
fn find_hardcoded_key(file: &ParsedFile) -> Option<Finding> {
    let source = file.source.as_bytes();
    let tree = &file.tree;

    // Query for const items with byte array literals
    let query_str = r#"
        (const_item
            name: (ident) @name
            value: (array) @array
        )
    "#;

    let query = Query::new(&tree_sitter_rust::LANGUAGE.into(), query_str).ok()?;
    let mut cursor = QueryCursor::new();

    let mut matches = cursor.matches(&query, tree.root_node(), source);
    while let Some(match_) = matches.next() {
        for capture in match_.captures() {
            if capture.index == 1 { // @array capture
                let node = capture.node;
                if let Ok(text) = node.utf8_text(source) {
                    // Extract byte values from array literal
                    if let Some(bytes) = extract_byte_array(text) {
                        if is_high_entropy(&bytes) {
                            let range = node_to_range(node);
                            return Some(Finding {
                                rule_id: "RUST-CRYPTO-001".into(),
                                file: file.path.clone(),
                                range,
                                severity: Severity::High,
                                message: "Hardcoded cryptographic key detected".into(),
                                snippet: text.chars().take(100).collect(),
                                remediation: "Load keys from environment variables or a key management system.".into(),
                            });
                        }
                    }
                }
            }
        }
    }
    None
}

/// Find weak cryptographic algorithms
fn find_weak_algorithm(file: &ParsedFile) -> Option<Finding> {
    let source = file.source.as_bytes();
    let tree = &file.tree;

    // Known weak algorithms in Rust ecosystem
    let weak_algos = [
        "md5", "MD5", "Md5",
        "sha1", "SHA1", "Sha1",
        "des", "DES", "Des",
        "rc4", "RC4", "Rc4",
        "rc2", "RC2",
    ];

    let query_str = r#"
        (use_declaration
            (use_tree
                (use_as_clause
                    path: (scoped_identifier) @path
                )
            )
        )
        (call_expression
            function: (scoped_identifier) @call
        )
        (struct_expression
            path: (scoped_identifier) @struct
        )
    "#;

    let query = Query::new(&tree_sitter_rust::LANGUAGE.into(), query_str).ok()?;
    let mut cursor = QueryCursor::new();

    let mut matches = cursor.matches(&query, tree.root_node(), source);
    while let Some(match_) = matches.next() {
        for capture in match_.captures() {
            if let Ok(text) = capture.node.utf8_text(source) {
                for weak in &weak_algos {
                    if text.to_lowercase().contains(&weak.to_lowercase()) {
                        let range = node_to_range(capture.node);
                        return Some(Finding {
                            rule_id: "RUST-CRYPTO-002".into(),
                            file: file.path.clone(),
                            range,
                            severity: Severity::High,
                            message: format!("Weak cryptographic algorithm detected: {}", text),
                            snippet: text.chars().take(100).collect(),
                            remediation: "Use strong algorithms like AES-GCM, ChaCha20-Poly1305, SHA-256, or SHA-3.".into(),
                        });
                    }
                }
            }
        }
    }
    None
}

/// Find static IV/nonce reuse
fn find_static_iv(file: &ParsedFile) -> Option<Finding> {
    let source = file.source.as_bytes();
    let tree = &file.tree;

    // Look for hardcoded nonces in Nonce::from_slice or similar
    let query_str = r#"
        (call_expression
            function: (scoped_identifier
                path: (scoped_identifier
                    (ident) @method
                )
            )
        )
    "#;

    let query = Query::new(&tree_sitter_rust::LANGUAGE.into(), query_str).ok()?;
    let mut cursor = QueryCursor::new();

    let mut matches = cursor.matches(&query, tree.root_node(), source);
    while let Some(match_) = matches.next() {
        for capture in match_.captures() {
            if let Ok(text) = capture.node.utf8_text(source) {
                if text.contains("from_slice") || text.contains("Nonce::new") {
                    // Check if argument is a byte string literal
                    let parent = capture.node.parent();
                    if let Some(parent) = parent {
                        if let Ok(parent_text) = parent.utf8_text(source) {
                            if parent_text.contains("b\"") || parent_text.contains("b'") {
                                let range = node_to_range(capture.node);
                                return Some(Finding {
                                    rule_id: "RUST-CRYPTO-003".into(),
                                    file: file.path.clone(),
                                    range,
                                    severity: Severity::High,
                                    message: "Static IV/nonce detected - IVs must be unique per encryption".into(),
                                    snippet: parent_text.chars().take(100).collect(),
                                    remediation: "Generate a unique random IV/nonce for each encryption operation using a CSPRNG.".into(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

/// Find ECB mode usage
fn find_ecb_mode(file: &ParsedFile) -> Option<Finding> {
    let source = file.source.as_bytes();
    let tree = &file.tree;

    let query_str = r#"
        (scoped_identifier
            path: (scoped_identifier
                (ident) @part1
                (ident) @part2
            )
        )
    "#;

    let query = Query::new(&tree_sitter_rust::LANGUAGE.into(), query_str).ok()?;
    let mut cursor = QueryCursor::new();

    let mut matches = cursor.matches(&query, tree.root_node(), source);
    while let Some(match_) = matches.next() {
        let mut has_ecb = false;
        let mut has_block_mode = false;

        let captures = match_.captures();
        for capture in captures {
            if let Ok(text) = capture.node.utf8_text(source) {
                let lower = text.to_lowercase();
                if lower == "ecb" { has_ecb = true; }
                if lower == "blockmode" || lower == "block_mode" || lower == "ecb" { has_block_mode = true; }
            }
        }

        if has_ecb && has_block_mode {
            let range = node_to_range(captures[0].node);
            return Some(Finding {
                rule_id: "RUST-CRYPTO-004".into(),
                file: file.path.clone(),
                range,
                severity: Severity::High,
                message: "ECB mode detected - ECB is not semantically secure".into(),
                snippet: "ECB mode usage detected".into(),
                remediation: "Use authenticated encryption modes like AES-GCM or ChaCha20-Poly1305 instead of ECB.".into(),
            });
        }
    }
    None
}

/// Find insecure random usage
fn find_insecure_random(file: &ParsedFile) -> Option<Finding> {
    let source = file.source.as_bytes();
    let tree = &file.tree;

    let query_str = r#"
        (use_declaration
            (use_tree
                (use_as_clause
                    path: (scoped_identifier) @path
                )
            )
        )
        (call_expression
            function: (scoped_identifier) @call
        )
    "#;

    let query = Query::new(&tree_sitter_rust::LANGUAGE.into(), query_str).ok()?;
    let mut cursor = QueryCursor::new();

    let mut matches = cursor.matches(&query, tree.root_node(), source);
    while let Some(match_) = matches.next() {
        for capture in match_.captures() {
            if let Ok(text) = capture.node.utf8_text(source) {
                let lower = text.to_lowercase();
                if lower.contains("thread_rng") ||
                   (lower.contains("osrng") && !lower.contains("rand_chacha")) {
                    let range = node_to_range(capture.node);
                    return Some(Finding {
                        rule_id: "RUST-CRYPTO-005".into(),
                        file: file.path.clone(),
                        range,
                        severity: Severity::Medium,
                        message: format!("Insecure random number generator: {}", text),
                        snippet: text.chars().take(100).collect(),
                        remediation: "Use rand::rngs::OsRng or rand_chacha::ChaChaRng for cryptographic randomness.".into(),
                    });
                }
            }
        }
    }
    None
}

/// Extract byte array from array literal text
fn extract_byte_array(text: &str) -> Option<Vec<u8>> {
    // Remove brackets and split by comma
    let text = text.trim().trim_start_matches('[').trim_end_matches(']');
    let parts: Vec<&str> = text.split(',').collect();
    let mut bytes = Vec::new();
    for part in parts {
        let part = part.trim();
        if part.starts_with("0x") || part.starts_with("0X") {
            if let Ok(byte) = u8::from_str_radix(&part[2..], 16) {
                bytes.push(byte);
            }
        } else if let Ok(byte) = part.parse::<u8>() {
            bytes.push(byte);
        }
    }
    if bytes.is_empty() { None } else { Some(bytes) }
}

/// Convert tree-sitter node to Range
fn node_to_range(node: Node) -> Range {
    Range {
        start_line: node.start_position().row + 1,
        start_col: node.start_position().column + 1,
        end_line: node.end_position().row + 1,
        end_col: node.end_position().column + 1,
    }
}