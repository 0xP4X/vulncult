use vulncult_scanner::scan;
use vulncult_config::Config;
use vulncult_rules::RuleRegistry;
use tempfile::tempdir;

#[test]
fn scan_returns_result_with_stats() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("test.rs"), "fn main() {}").unwrap();
    let config = Config::default();
    let registry = vulncult_rules::RuleRegistry::new(&config.rules);
    let result = scan(dir.path(), &config, &registry).unwrap();
    assert!(result.stats.duration_ms > 0);
    assert_eq!(result.stats.files_scanned, 1);
}