//! VulnCult API client crate.
//!
//! Authentication (`auth`) and HTTP client (`client`) modules for talking to
//! the VulnCult backend.

pub mod auth;
pub mod client;

pub use auth::AccountInfo;
