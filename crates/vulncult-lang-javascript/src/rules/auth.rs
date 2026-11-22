//! Authentication/Authorization weakness rules for JavaScript/TypeScript

use vulncult_rules::{Rule, Severity, Finding, RuleContext};
use vulncult_config::Language;
use vulncult_core::{ParsedFile, Range};
use tree_sitter::{Query, QueryCursor, Node};
use streaming_iterator::StreamingIterator;
use regex::Regex;
use lazy_static::lazy_static;

/// JS-AUTH-001: Missing authentication/authorization checks
pub const JS_AUTH_001: Rule = Rule {
    id: "JS-AUTH-001",
    title: "Missing authentication/authorization check",
    severity: Severity::High,
    languages: &[Language::JavaScript, Language::TypeScript],
    tags: &["auth", "owasp:a01", "cwe:306"],
    matcher: |file, _| find_missing_auth(file),
};

/// JS-AUTH-002: Insecure JWT handling (none algorithm, weak secret)
pub const JS_AUTH_002: Rule = Rule {
    id: "JS-AUTH-002",
    title: "Insecure JWT handling (none algorithm, weak secret)",
    severity: Severity::High,
    languages: &[Language::JavaScript, Language::TypeScript],
    tags: &["auth", "jwt", "owasp:a02", "cwe:345"],
    matcher: |file, _| find_insecure_jwt(file),
};

lazy_static! {
    static ref JWT_INSECURE_PATTERNS: Vec<(&'static str, Regex)> = vec![
        ("none_algorithm", Regex::new(r#"(?i)(?:jwt|jsonwebtoken)\.(?:verify|decode)\s*\(\s*[^,]*,\s*(?:['\"]none['\"]|null)"#).unwrap()),
        ("weak_secret", Regex::new(r#"(?i)(?:jwt|jsonwebtoken)\.(?:sign|verify)\s*\([^,]*,\s*['\"][a-zA-Z0-9]{1,15}['\"]"#).unwrap()),
        ("no_verification", Regex::new(r#"(?i)jwt\.decode\s*\([^)]*\)"#).unwrap()),
        ("alg_none", Regex::new(r#"(?i)algorithm\s*[:=]\s*['\"]none['\"]"#).unwrap()),
        ("no_expiration", Regex::new(r#"(?i)jwt\.sign\s*\(""#).unwrap()),
    ];
}

/// Find missing authentication/authorization checks
fn find_missing_auth(file: &ParsedFile) -> Option<Finding> {
    // This is a heuristic - look for route handlers without auth middleware
    // More sophisticated analysis would require data flow analysis
    let source = &file.source;

    // Look for route handlers (Express, Fastify, Koa, etc.)
    // We check for route definitions and then check if they have auth middleware
    let route_patterns = [
        Regex::new(r#"app\.(get|post|put|delete|patch|all)\s*\(\s*["'][^"']*["']\s*,\s*[^)]*\)"#).unwrap(),
        Regex::new(r#"router\.(get|post|put|delete|patch|all)\s*\(\s*["'][^"']*["']\s*,\s*[^)]*\)"#).unwrap(),
    ];

    // Auth-related keywords to check for in route handlers
    let auth_keywords = ["auth", "authenticate", "requireAuth", "isAuthenticated", "checkAuth", "verifyToken", "jwt", "passport"];

    for pattern in route_patterns.iter() {
        for mat in pattern.find_iter(&file.source) {
            let start = mat.start();
            let end = mat.end();
            let matched = &file.source[start..end];

            // Check if any auth keyword is present in the route handler
            let has_auth = auth_keywords.iter().any(|kw| matched.to_lowercase().contains(&kw.to_lowercase()));

            if !has_auth {
                if let (Some(start_pos), Some(end_pos)) = (point_from_byte(&file.tree, start), point_from_byte(&file.tree, end)) {
                    let range = Range {
                        start_line: start_pos.row + 1,
                        start_col: start_pos.column + 1,
                        end_line: end_pos.row + 1,
                        end_col: end_pos.column + 1,
                    };
                    let snippet = file.source[start..end.min(start + 150)].to_string();
                    return Some(Finding {
                        rule_id: "JS-AUTH-001".into(),
                        file: file.path.clone(),
                        range,
                        severity: Severity::High,
                        message: "Potential missing authentication/authorization check on route".into(),
                        snippet,
                        remediation: "Add authentication middleware (e.g., passport, jwt.verify, custom auth middleware) to protected routes. Ensure all sensitive endpoints require authentication and authorization.".into(),
                    });
                }
            }
        }
    }
    None
}

/// Find insecure JWT handling
fn find_insecure_jwt(file: &ParsedFile) -> Option<Finding> {
    for (name, pattern) in JWT_INSECURE_PATTERNS.iter() {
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
                let snippet = file.source[start..end.min(start + 150)].to_string();
                return Some(Finding {
                    rule_id: "JS-AUTH-002".into(),
                    file: file.path.clone(),
                    range,
                    severity: Severity::High,
                    message: format!("Insecure JWT handling detected ({})", name),
                    snippet,
                    remediation: {
                        if *name == "none_algorithm" {
                            "Never use 'none' algorithm for JWT. Always specify a strong algorithm like RS256 or ES256."
                        } else if *name == "weak_secret" {
                            "Use a strong secret (at least 32 bytes/256 bits) for HMAC algorithms. Use RS256/ES256 with asymmetric keys for better security."
                        } else if *name == "no_verification" {
                            "Always verify JWT signatures using jwt.verify(). Never use jwt.decode() for validation."
                        } else if *name == "alg_none" {
                            "Never set algorithm to 'none'. Always specify a strong algorithm like RS256 or ES256."
                        } else if *name == "no_expiration" {
                            "Always set expiration (exp) claim on JWT tokens. Use short-lived access tokens (15-60 min) with refresh tokens."
                        } else {
                            "Review JWT implementation for security best practices."
                        }
                    }.into(),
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