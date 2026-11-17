# Task 3 Report: Auth Commands + API Key Storage

## Status: DONE

## Commits
- `61a58f4` - feat: auth commands with OS keyring storage
- `2b6e8b9` - fix: idempotent auth logout, account status, handlers in commands.rs

## Files Created/Updated
- `crates/vulncult-api/src/auth.rs` (new - AuthClient with OS keyring; `delete_key` made idempotent)
- `crates/vulncult-api/src/client.rs` (new - async ApiClient with bearer auth)
- `crates/vulncult-api/src/lib.rs` (updated to export `auth` and `client` modules + `AccountInfo`)
- `crates/vulncult-api/tests/auth.rs` (new - integration test `auth_save_and_load_key`)
- `crates/vulncult-cli/src/commands.rs` (new - `handle_auth` for login/status/logout + key validation + account fetch)
- `crates/vulncult-cli/src/main.rs` (wired `Commands::Auth` to `commands::handle_auth`)
- `crates/vulncult-cli/Cargo.toml` (already had `reqwest` blocking feature via Task 3 base commit)
- `crates/vulncult-api/Cargo.toml` (already had `keyring` dep)

## Test Results
```
cargo test -p vulncult-api auth_save_and_load_key

running 1 test
test auth_save_and_load_key ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in ~0.3s
```
Full `cargo test -p vulncult-api` passes (lib, integration, doc tests all ok).

## Implementation Details

### AuthClient (OS Keyring)
- Uses `keyring` crate for cross-platform credential storage (libsecret/Keychain/WinCred)
- `AuthClient::new()` builds `Entry::new("vulncult", "api_key")`
- `save_key(&str)`, `load_key() -> Option<String>`, `delete_key()` delegate to keyring
- `delete_key` tolerates missing entry (idempotent logout — exit 0 even when no key stored)

### ApiClient (Async HTTP)
- `reqwest`-based client with bearer-token auth header
- `verify_key()` against `POST /api/auth/verify`
- `account()` against `GET /api/account` returning `AccountInfo`
- Default endpoint `https://vulncult.fly.dev`, configurable via config

### CLI Commands
- `vulncult auth login` — prompts for key, validates via API, saves to keyring
- `vulncult auth status` — loads key, fetches `/api/account` (email/plan/credits), falls back to masked key
- `vulncult auth logout` — deletes key from keyring, prints "Logged out"

## Concerns
- CLI validation uses blocking `reqwest` while `ApiClient` is async — intentional split kept from Task 3 base; unified in Task 14.
- `client.rs` async `ApiClient` and the CLI's blocking validator are separate HTTP paths; acceptable for now.
- Keyring test requires an OS keyring available (verified working with libsecret on this machine); may fail in headless CI without secret-service.
- Real backend at `vulncult.fly.dev` returns 404 for `/api/auth/verify` currently — `login` correctly propagates API failures as exit 2.

## Ready for review