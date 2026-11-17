// Test fixture for RUST-SECRETS-003: Generic high-entropy strings + context
const API_KEY: &str = "sk_live_1234567890abcdef1234567890abcdef12345678";
const PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD...\n-----END PRIVATE KEY-----";
const DATABASE_URL: &str = "postgresql://user:supersecretpassword123@localhost/db";
const JWT_SECRET: &str = "super_secret_jwt_signing_key_that_is_very_long_and_secure";

fn main() {}