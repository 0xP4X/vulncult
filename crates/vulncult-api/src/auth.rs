//! Authentication client using OS keyring for API key storage.

use keyring::Entry;
use serde::{Deserialize, Serialize};

const SERVICE: &str = "vulncult";
const USER: &str = "api_key";

#[derive(Debug, Serialize, Deserialize)]
pub struct AccountInfo {
    pub email: String,
    pub plan: String,
    pub credits_remaining: u32,
}

pub struct AuthClient {
    entry: Entry,
}

impl AuthClient {
    pub fn new() -> Result<Self, keyring::Error> {
        Ok(Self { entry: Entry::new(SERVICE, USER) })
    }
    pub fn save_key(&self, key: &str) -> Result<(), keyring::Error> {
        self.entry.set_password(key)
    }
    pub fn load_key(&self) -> Result<Option<String>, keyring::Error> {
        Ok(self.entry.get_password().ok())
    }
    pub fn delete_key(&self) -> Result<(), keyring::Error> {
        self.entry.delete_password().ok();
        Ok(())
    }
}