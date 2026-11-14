use vulncult_rules::{RuleRegistry, Rule, Finding, RuleContext};
use vulncult_config::{RulesConfig, Language, Severity};

static RUST_LANG: [Language; 1] = [Language::Rust];

fn dummy_rule(id: &'static str, severity: Severity) -> Rule {
    Rule {
        id,
        title: "test",
        severity,
        languages: &RUST_LANG,
        tags: &[],
        matcher: |_, _| None,
    }
}

#[test]
fn registry_respects_disable_and_severity_override() {
    let config = RulesConfig {
        disable: vec!["RUST-TEST-002".to_string()],
        severity_overrides: [("RUST-TEST-001".to_string(), Severity::Critical)].into_iter().collect(),
    };
    let mut registry = RuleRegistry::new(&config);

    // Add test rules
    registry.register_rules(vec![
        dummy_rule("RUST-TEST-001", Severity::High),
        dummy_rule("RUST-TEST-002", Severity::Medium),
        dummy_rule("RUST-TEST-003", Severity::Low),
    ]);

    // RUST-TEST-002 should be disabled
    assert!(!registry.rules.iter().any(|r| r.id == "RUST-TEST-002"));

    // RUST-TEST-001 should have severity overridden to Critical
    let rule_001 = registry.rules.iter().find(|r| r.id == "RUST-TEST-001").unwrap();
    assert_eq!(rule_001.severity, Severity::Critical);

    // RUST-TEST-003 should keep original severity
    let rule_003 = registry.rules.iter().find(|r| r.id == "RUST-TEST-003").unwrap();
    assert_eq!(rule_003.severity, Severity::Low);
}