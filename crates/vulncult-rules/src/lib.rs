// Minimal rules crate stub
use vulncult_config::{Language, RulesConfig, Severity};
use vulncult_core::{ParsedFile, Finding};
use std::path::PathBuf;

pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub languages: &'static [Language],
    pub tags: &'static [&'static str],
    pub matcher: fn(&ParsedFile, &RuleContext) -> Option<Finding>,
}

pub struct RuleContext {
    pub config: RulesConfig,
}

pub struct RuleRegistry {
    rules: Vec<Rule>,
}

impl RuleRegistry {
    pub fn new(config: &RulesConfig) -> Self {
        Self { rules: vec![] }
    }

    pub fn run(&self, _file: &ParsedFile) -> Vec<Finding> {
        vec![]
    }
}