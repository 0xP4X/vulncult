//! Rust language adapter for VulnCult SAST scanner.
//! Provides Rust-specific rules for crypto weaknesses and secrets detection.

pub mod rules;

use vulncult_rules::Rule;
use vulncult_config::Language;

/// All Rust crypto rules (RUST-CRYPTO-001 through RUST-CRYPTO-005)
pub const RUST_CRYPTO_RULES: &[Rule] = &[
    rules::crypto::RUST_CRYPTO_001,
    rules::crypto::RUST_CRYPTO_002,
    rules::crypto::RUST_CRYPTO_003,
    rules::crypto::RUST_CRYPTO_004,
    rules::crypto::RUST_CRYPTO_005,
];

/// All Rust secrets rules (RUST-SECRETS-001 through RUST-SECRETS-003)
pub const RUST_SECRETS_RULES: &[Rule] = &[
    rules::secrets::RUST_SECRETS_001,
    rules::secrets::RUST_SECRETS_002,
    rules::secrets::RUST_SECRETS_003,
];

/// All Rust rules combined
pub const RUST_RULES: &[Rule] = &[
    rules::crypto::RUST_CRYPTO_001,
    rules::crypto::RUST_CRYPTO_002,
    rules::crypto::RUST_CRYPTO_003,
    rules::crypto::RUST_CRYPTO_004,
    rules::crypto::RUST_CRYPTO_005,
    rules::secrets::RUST_SECRETS_001,
    rules::secrets::RUST_SECRETS_002,
    rules::secrets::RUST_SECRETS_003,
];