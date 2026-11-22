//! JavaScript/TypeScript language adapter for VulnCult SAST scanner.
//! Provides JS/TS-specific rules for secrets, crypto, and auth issues.

pub mod rules;

use vulncult_rules::Rule;
use vulncult_config::Language;

/// All JavaScript secrets rules
pub const JS_SECRETS_RULES: &[Rule] = &[
    rules::secrets::JS_SECRETS_001,
    rules::secrets::JS_SECRETS_002,
    rules::secrets::JS_SECRETS_003,
];

/// All JavaScript crypto rules
pub const JS_CRYPTO_RULES: &[Rule] = &[
    rules::crypto::JS_CRYPTO_001,
    rules::crypto::JS_CRYPTO_002,
    rules::crypto::JS_CRYPTO_003,
];

/// All JavaScript auth rules
pub const JS_AUTH_RULES: &[Rule] = &[
    rules::auth::JS_AUTH_001,
    rules::auth::JS_AUTH_002,
];

/// All JavaScript rules combined
pub const JS_RULES: &[Rule] = &[
    rules::secrets::JS_SECRETS_001,
    rules::secrets::JS_SECRETS_002,
    rules::secrets::JS_SECRETS_003,
    rules::crypto::JS_CRYPTO_001,
    rules::crypto::JS_CRYPTO_002,
    rules::crypto::JS_CRYPTO_003,
    rules::auth::JS_AUTH_001,
    rules::auth::JS_AUTH_002,
];

/// All TypeScript rules (same as JS for now, TS-specific rules can be added)
pub const TS_RULES: &[Rule] = &[
    rules::secrets::JS_SECRETS_001,
    rules::secrets::JS_SECRETS_002,
    rules::secrets::JS_SECRETS_003,
    rules::crypto::JS_CRYPTO_001,
    rules::crypto::JS_CRYPTO_002,
    rules::crypto::JS_CRYPTO_003,
    rules::auth::JS_AUTH_001,
    rules::auth::JS_AUTH_002,
];