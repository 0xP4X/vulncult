# Task 6: Rule Engine + Config Integration (disable, severity override)

## Context
Sixth task of the VulnCult CLI SAST scanner. Implements the rule engine with config integration for disabling rules and severity overrides.

## Requirements (verbatim from plan)

### Files to Create/Update:
- `crates/vulncult-rules/Cargo.toml` (may need updates)
- `crates/vulncult-rules/src/lib.rs` (replace stub with full implementation)
- `crates/vulncult-rules/src/model.rs` (new file)
- `crates/vulncult-rules/src/registry.rs` (new file)
- `crates/vulncult-rules/tests/registry.rs`

### Interfaces to Produce:
- `RuleRegistry::new(config: &RulesConfig) -> RuleRegistry`
- `registry.run(&ParsedFile) -> Vec<Finding>`
- `Rule { id, title, severity, languages, tags, matcher }`
- `Finding { rule_id, file, range, severity, message, snippet, remediation }`
- `RuleContext { config: RulesConfig }`

### Exact Code from Plan:

**Rule Engine (verbatim):**
```rust
// crates/vulncult-rules/src/model.rs
use vulncult_config::{Language, RulesConfig, Severity};
use vulncult_core::{ParsedFile, Finding, PathBuf};

pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub languages: &'static [Language],
    pub tags: &'static [&'static str],
    pub matcher: fn(&ParsedFile, &RuleContext) -> Option<Finding>,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    pub file: PathBuf,
    pub range: Range,
    pub severity: Severity,
    pub message: String,
    pub snippet: String,
    pub remediation: String,
}

pub struct RuleContext {
    pub config: RulesConfig,
}

pub struct RuleRegistry {
    rules: Vec<Rule>,
}

impl RuleRegistry {
    pub fn new(config: &RulesConfig) -> Self {
        let mut rules = vec![/* all rules */];
        // Filter disabled
        rules.retain(|r| !config.disable.contains(&r.id));
        // Apply severity overrides
        for r in &mut rules {
            if let Some(sev) = config.severity_overrides.get(r.id) {
                r.severity = *sev;
            }
        }
        Self { rules }
    }
    pub fn run(&self, file: &ParsedFile) -> Vec<Finding> {
        self.rules.iter()
            .filter(|r| r.languages.contains(&file.language))
            .filter_map(|r| (r.matcher)(file, &RuleContext { config: ... }))
            .collect()
    }
}
```

### Test (verbatim from plan):
```rust
// crates/vulncult-rules/tests/registry.rs
use vulncult_rules::{RuleRegistry, Rule, Severity, Finding, Language};
use vulncult_config::RulesConfig;
use vulncult_core::ParsedFile;

fn dummy_rule(id: &str, lang: Language) -> Rule {
    Rule { id, title: "test", severity: Severity::High, languages: &[lang], tags: &[], matcher: |_,_| None }
}

#[test]
fn registry_respects_disable_and_severity_override() {
    let config = RulesConfig {
        disable: vec!["RUST-TEST-002".into()],
        severity_overrides: [("RUST-TEST-001".into(), Severity::Critical)].into(),
    };
    let registry = RuleRegistry::new(&config);
    assert!(!registry.rules.iter().any(|r| r.id == "RUST-TEST-002"));
    assert_eq!(registry.rules.iter().find(|r| r.id == "RUST-TEST-001").unwrap().severity, Severity::Critical);
}
```

## Global Constraints (from plan)
- Rust MSRV: 1.75+
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)

## Report File
Write your full report to: `.superpowers/sdd/task-6-report.md`

## Deliverables
1. All files created/updated per the brief
2. Test passes: `cargo test -p vulncult-rules registry_respects_disable_and_severity_override`
3. Commit with message: `feat: rule engine with disable/severity override`
4. Report file with: status, commits, test summary, any concerns
