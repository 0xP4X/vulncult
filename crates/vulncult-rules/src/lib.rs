//! VulnCult rule engine.

pub mod model;
pub mod registry;

pub use model::{Rule, RuleContext, Finding};
pub use registry::RuleRegistry;