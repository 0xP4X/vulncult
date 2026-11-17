# Task 6 Report: Rule Engine + Config Integration

## Status: DONE

## Commits
- `3dbf785` - feat: rule engine with disable/severity override

## Files Created/Updated
- `crates/vulncult-rules/src/model.rs` (new - Rule, Finding, RuleContext types)
- `crates/vulncult-rules/src/registry.rs` (new - RuleRegistry with disable/severity override)
- `crates/vulncult-rules/tests/registry.rs` (new - integration test)
- `crates/vulncult-core/src/lib.rs` (re-export vulncult_config::Severity)

## Test Results
```
running 1 test
test registry_respects_disable_and_severity_override ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

## Implementation Details

### Rule Types
```rust
pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub languages: &'static [Language],
    pub tags: &'static [&'static str],
    pub matcher: fn(&ParsedFile, &RuleContext) -> Option<Finding>,
}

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
```

### RuleRegistry
```rust
pub struct RuleRegistry {
    pub rules: Vec<Rule>,
    config: RulesConfig,
}

impl RuleRegistry {
    pub fn new(config: &RulesConfig) -> Self { ... }
    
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
    
    pub fn register_rules(&mut self, mut new_rules: Vec<Rule>) {
        self.apply_config(&mut new_rules);
        self.rules.extend(new_rules);
    }
    
    pub fn run(&self, file: &ParsedFile) -> Vec<Finding> {
        self.rules.iter()
            .filter(|r| r.languages.contains(&file.language))
            .filter_map(|r| (r.matcher)(file, &RuleContext { config: self.config.clone() }))
            .collect()
    }
}
```

### Config Integration
- Disabled rules filtered at registration time
- Severity overrides applied at registration time
- Config stored in registry for runtime access

## Test Coverage
- `registry_respects_disable_and_severity_override` - verifies:
  - Disabled rules are filtered out
  - Severity overrides are applied
  - Non-disabled, non-overridden rules keep original severity

## Ready for review