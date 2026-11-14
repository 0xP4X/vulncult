//! Rule registry with config integration for disable/severity override.

use crate::model::{Rule, RuleContext, Finding};
use vulncult_config::RulesConfig;
use vulncult_core::ParsedFile;

pub struct RuleRegistry {
    pub rules: Vec<Rule>,
    config: RulesConfig,
}

impl RuleRegistry {
    /// Create a new rule registry with all rules, filtered by config.
    pub fn new(config: &RulesConfig) -> Self {
        let rules: Vec<Rule> = vec![];
        Self { rules, config: config.clone() }
    }

    fn apply_config(&mut self, rules: &mut Vec<Rule>) {
        // Filter disabled rules
        rules.retain(|r| !self.config.disable.iter().any(|d| d == r.id));
        // Apply severity overrides
        for r in rules.iter_mut() {
            if let Some(sev) = self.config.severity_overrides.get(r.id) {
                r.severity = *sev;
            }
        }
    }

    /// Register additional rules (called by language crates).
    pub fn register_rules(&mut self, mut new_rules: Vec<Rule>) {
        self.apply_config(&mut new_rules);
        self.rules.extend(new_rules);
    }

    /// Get all rules (for testing/inspection).
    pub fn all_rules(&self) -> &[Rule] {
        &self.rules
    }
}

impl RuleRegistry {
    /// Run all applicable rules against a parsed file.
    pub fn run(&self, file: &ParsedFile) -> Vec<Finding> {
        self.rules.iter()
            .filter(|r| r.languages.contains(&file.language))
            .filter_map(|r| (r.matcher)(file, &RuleContext { config: self.config.clone() }))
            .collect()
    }
}