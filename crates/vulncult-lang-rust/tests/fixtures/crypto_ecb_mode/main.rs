// Test fixture for RUST-CRYPTO-004: ECB mode usage
use aes::Aes128;
use block_modes::{BlockMode, Ecb};

fn main() {
    // ECB mode - BAD
    type Aes128Ecb = Ecb<Aes128>;
    let cipher = Aes128Ecb::new_from_slice(&[0u8; 16]).unwrap();
    let _ = cipher.encrypt_vec(b"plaintextplain");
}