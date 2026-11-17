// Test fixture for RUST-CRYPTO-002: Weak cryptographic algorithm
use md5::{Md5, Digest};
use sha1::{Sha1, Digest};
use des::Des;
use rc4::Rc4;

fn main() {
    let mut md5_hasher = Md5::new();
    md5_hasher.update(b"test");
    let _md5_result = md5_hasher.finalize();

    let mut sha1_hasher = Sha1::new();
    sha1_hasher.update(b"test");
    let _sha1_result = sha1_hasher.finalize();
}