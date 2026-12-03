//! Offline verification of VulnCult ledger receipts (`vulncult-receipt/v1`).
//!
//! A receipt is valid when its body is canonical JSON (sorted keys, no
//! whitespace), the body's SHA-256 is the entry hash, the key id is the first
//! 16 hex characters of SHA-256 of the public key, and the Ed25519 signature
//! over the body verifies. Nothing here trusts the server's own verdict.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn b64u(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).ok()
}

/// Python's `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
pub fn canonical(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical(&map[k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(items) => format!("[{}]", items.iter().map(canonical).collect::<Vec<_>>().join(",")),
        Value::Number(n) => {
            // Python prints floats with a decimal point; serde keeps the source text closely enough
            // for the integers and simple floats VulnCult signs.
            n.to_string()
        }
        other => serde_json::to_string(other).unwrap(),
    }
}

/// `public_keys`: key_id -> base64url raw Ed25519 public key (from /api/ledger/keys or pinned).
pub fn verify(receipt: &Value, public_keys: &[(String, String)]) -> Vec<Check> {
    let mut checks = Vec::new();
    let mut add = |name: &'static str, ok: bool, detail: String| checks.push(Check { name, ok, detail });

    let Some(body) = receipt.get("body").and_then(Value::as_str) else {
        add("format", false, "the receipt has no signed body".into());
        return checks;
    };
    match serde_json::from_str::<Value>(body) {
        Ok(parsed) => add("canonical body", canonical(&parsed) == body, "unaltered JSON form".into()),
        Err(_) => add("canonical body", false, "the body is not JSON".into()),
    }
    let digest = sha256_hex(body.as_bytes());
    let expected = receipt.get("entry_hash").and_then(Value::as_str).unwrap_or("");
    add("fingerprint", digest == expected, digest.clone());

    let key_id = receipt.get("key_id").and_then(Value::as_str).unwrap_or("");
    let Some((_, key_text)) = public_keys.iter().find(|(id, _)| id == key_id) else {
        add("published key", false, format!("key {key_id} is not a published VulnCult key"));
        return checks;
    };
    let Some(key_bytes) = b64u(key_text) else {
        add("published key", false, "the published key is not base64url".into());
        return checks;
    };
    add("published key", sha256_hex(&key_bytes)[..16] == *key_id, key_id.to_string());

    let signature = receipt.get("signature").and_then(Value::as_str).and_then(b64u);
    let ok = match (<[u8; 32]>::try_from(key_bytes.as_slice()), signature) {
        (Ok(raw), Some(sig)) => match (VerifyingKey::from_bytes(&raw), Signature::from_slice(&sig)) {
            (Ok(vk), Ok(sig)) => vk.verify(body.as_bytes(), &sig).is_ok(),
            _ => false,
        },
        _ => false,
    };
    add("signature", ok, if ok { "Ed25519, valid".into() } else { "does not match the body".into() });
    checks
}

pub fn all_ok(checks: &[Check]) -> bool {
    !checks.is_empty() && checks.iter().all(|c| c.ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signed() -> (Value, Vec<(String, String)>) {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let body = canonical(&serde_json::json!({"seq": 1, "statement": {"host": "acme.test", "grade": "A"}}));
        let key_id = sha256_hex(&pk)[..16].to_string();
        let receipt = serde_json::json!({
            "format": "vulncult-receipt/v1",
            "body": body,
            "entry_hash": sha256_hex(body.as_bytes()),
            "signature": URL_SAFE_NO_PAD.encode(sk.sign(body.as_bytes()).to_bytes()),
            "key_id": key_id,
        });
        (receipt, vec![(key_id, URL_SAFE_NO_PAD.encode(pk))])
    }

    #[test]
    fn canonical_matches_python() {
        let v = serde_json::json!({"b": [1, "é"], "a": {"z": null, "y": true}});
        assert_eq!(canonical(&v), r#"{"a":{"y":true,"z":null},"b":[1,"é"]}"#);
    }

    #[test]
    fn valid_receipt_passes() {
        let (r, keys) = signed();
        assert!(all_ok(&verify(&r, &keys)));
    }

    #[test]
    fn tampered_body_fails() {
        let (mut r, keys) = signed();
        let body = r["body"].as_str().unwrap().replace("\"A\"", "\"F\"");
        r["body"] = Value::String(body);
        let checks = verify(&r, &keys);
        assert!(!all_ok(&checks));
        assert!(!checks.iter().find(|c| c.name == "signature").unwrap().ok);
    }

    #[test]
    fn unknown_key_fails() {
        let (r, _) = signed();
        assert!(!all_ok(&verify(&r, &[])));
    }
}
