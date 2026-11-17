# Task 3: Auth Commands + API Key Storage

## Context
Third task of the VulnCult CLI SAST scanner. Implements authentication commands (login, status, logout) with OS keyring storage for API keys.

## Requirements (verbatim from plan)

### Files to Create/Update:
- `crates/vulncult-api/Cargo.toml` (may need updates)
- `crates/vulncult-api/src/lib.rs` (replace stub with full implementation)
- `crates/vulncult-api/src/auth.rs` (new file)
- `crates/vulncult-api/src/client.rs` (new file)
- `crates/vulncult-api/tests/auth.rs`
- `crates/vulncult-cli/src/commands.rs` (add auth command handlers)

### Interfaces to Produce:
- `AuthClient::new() -> Result<Self>` - uses OS keyring
- `AuthClient::save_key(&self, key: &str) -> Result<()>`
- `AuthClient::load_key(&self) -> Result<Option<String>>`
- `AuthClient::delete_key(&self) -> Result<()>`
- `ApiClient::new(api_key: &str) -> ApiClient` - HTTP client with auth
- CLI commands: `vulncult auth login`, `vulncult auth status`, `vulncult auth logout`

### Exact Code from Plan:

**AuthClient (verbatim):**
```rust
// crates/vulncult-api/src/auth.rs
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
    pub fn new() -> Result<Self> {
        Ok(Self { entry: Entry::new(SERVICE, USER)? })
    }
    pub fn save_key(&self, key: &str) -> Result<()> { self.entry.set_password(key) }
    pub fn load_key(&self) -> Result<Option<String>> { self.entry.get_password().ok() }
    pub fn delete_key(&self) -> Result<()> { self.entry.delete_credential().ok(); Ok(()) }
}
```

**CLI Auth Commands (verbatim):**
```rust
// crates/vulncult-cli/src/commands.rs (add to AuthCmd handling)
async fn handle_auth(cmd: AuthCmd, api_cfg: &ApiConfig) -> Result<()> {
    let auth = AuthClient::new()?;
    match cmd {
        AuthCmd::Login => { /* prompt for key, validate via API /api/auth/verify, save */ }
        AuthCmd::Status => { /* load key, call /api/account, print AccountInfo */ }
        AuthCmd::Logout => { auth.delete_key()?; println!("Logged out"); }
    }
    Ok(())
}
```

### Test (verbatim from plan):
```rust
// crates/vulncult-api/tests/auth.rs
use vulncult_api::auth::AuthClient;

#[test]
fn auth_save_and_load_key() {
    let client = AuthClient::new().unwrap();
    client.save_key("test-key-123").unwrap();
    let loaded = client.load_key().unwrap();
    assert_eq!(loaded, Some("test-key-123".to_string()));
    client.delete_key().unwrap();
    assert!(client.load_key().unwrap().is_none());
}
```

## Global Constraints (from plan)
- Rust MSRV: 1.75+
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)
- API endpoint: `https://vulncult.fly.dev` (configurable)
- Exit codes: 0 = clean, 1 = findings, 2 = error

## Report File
Write your full report to: `.superpowers/sdd/task-3-report.md`

## Deliverables
1. All files created/updated per the brief
2. Test passes: `cargo test -p vulncult-api auth_save_and_load_key`
3. Commit with message: `feat: auth commands with OS keyring storage`
4. Report file with: status, commits, test summary, any concerns
