// Test fixture for RUST-CRYPTO-003: Static IV / nonce reuse
use aes_gcm::{Aes256Gcm, Nonce};

fn main() {
    // Static IV - BAD
    let static_iv = Nonce::from_slice(b"staticiv12"); // 12 bytes
    let cipher = Aes256Gcm::new_from_slice(&[0u8; 32]).unwrap();
    let _ = cipher.encrypt(static_iv, b"plaintext");
}