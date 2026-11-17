// Test fixture for RUST-CRYPTO-005: Insecure random
use rand::thread_rng;
use rand::Rng;

fn main() {
    // thread_rng() - not cryptographically secure
    let mut rng = thread_rng();
    let _random_bytes: [u8; 32] = rng.gen();
}