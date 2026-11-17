# Task 8: Rust Language Adapter + 5 Crypto Rules + 3 Secrets Rules

## Context
Eighth task of the VulnCult CLI SAST scanner. Implements the Rust language adapter using tree-sitter-rust + syn for macro expansion, plus 5 crypto rules and 3 secrets rules with snapshot tests.

## Requirements (verbatim from plan)

### Files to Create/Update:
- `crates/vulncult-lang-rust/Cargo.toml` (add syn, tree-sitter-rust deps)
- `crates/vulncult-lang-rust/src/lib.rs` (export rules)
- `crates/vulncult-lang-rust/src/rules/crypto.rs` (5 crypto rules)
- `crates/vulncult-lang-rust/src/rules/secrets.rs` (3 secrets rules)
- `crates/vulncult-lang-rust/src/visitor.rs` (syn integration for macros)
- `crates/vulncult-lang-rust/tests/rules.rs` (snapshot tests)
- `crates/vulncult-lang-rust/tests/fixtures/*.rs` (test fixtures)

### Interfaces to Produce:
- `RUST_CRYPTO_RULES: &[Rule]` (5 rules)
- `RUST_SECRETS_RULES: &[Rule]` (3 rules)

### Rules to Implement:

**Crypto Rules (RUST-CRYPTO-001 to 005):**
1. `RUST-CRYPTO-001` - Hardcoded cryptographic key (entropy check on byte arrays)
2. `RUST-CRYPTO-002` - Weak cryptographic algorithm (DES, RC4, MD5, SHA1)
3. `RUST-CRYPTO-003` - Static IV / nonce reuse
4. `RUST-CRYPTO-004` - ECB mode usage
5. `RUST-CRYPTO-005` - Insecure random (rand::thread_rng, OsRng without proper crate)

**Secrets Rules (RUST-SECRETS-001 to 003):**
1. `RUST-SECRETS-001` - AWS keys (AKIA, ASIA patterns)
2. `RUST-SECRETS-002` - GitHub tokens (ghp_, ghs_, gho_, ghr_, ghu_)
3. `RUST-SECRETS-003` - Generic high-entropy strings + context (API key patterns, private keys)

### Exact Code from Plan:

**Rule Structure (verbatim):**
```rust
pub const RUST_CRYPTO_RULES: &[Rule] = &[
    Rule {
        id: "RUST-CRYPTO-001",
        title: "Hardcoded cryptographic key",
        severity: Severity::High,
        languages: &[Language::Rust],
        tags: &["crypto", "owasp:a02", "cwe:798"],
        matcher: |file, _| find_hardcoded_key(file),
    },
    // ... 002-005
];

fn find_hardcoded_key(file: &ParsedFile) -> Option<Finding> {
    // tree-sitter query: (const_item (ident) (array) @key)
    // + entropy check on byte array literal
    // + syn for const fn / macro expanded keys
}
```

### Test (verbatim from plan):
```rust
// crates/vulncult-lang-rust/tests/rules.rs
use vulncult_lang_rust::{RUST_CRYPTO_RULES, RUST_SECRETS_RULES};
use vulncult_core::{parse_file, discovery::{discover_files, Language}};
use vulncult_config::Config;
use insta::assert_json_snapshot;

#[test]
fn crypto_rule_001_hardcoded_key() {
    let dir = test_fixture_dir("crypto_hardcoded_key");
    let config = Config::default();
    let files = discover_files(&config, &dir).unwrap();
    let parsed = parse_file(&files[0]).unwrap();
    let findings: Vec<_> = RUST_CRYPTO_RULES[0].matcher(&parsed, &Default::default()).into_iter().collect();
    assert_json_snapshot!(findings);
}
```

## Global Constraints (from plan)
- Rust MSRV: 1.75+
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)

## Report File
Write your full report to: `.superpowers/sdd/task-8-report.md`

## Deliverables
1. All files created/updated per the brief
2. Test passes: `cargo test -p vulncult-lang-rust crypto_rule_001_hardcoded_key`
3. Commit with message: `feat: rust language adapter with crypto/secrets rules`
4. Report file with: status, commits, test summary, any concerns
