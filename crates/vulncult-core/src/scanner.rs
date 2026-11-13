//! Scanner orchestration.

use vulncult_config::Config;
use vulncult_rules::RuleRegistry;
use std::path::Path;

pub fn scan(root: &Path, config: &Config, registry: &RuleRegistry) -> anyhow::Result<crate::ScanResult> {
    // TODO: Implement scanner orchestration
    Ok(crate::ScanResult {
        findings: vec![],
        stats: crate::ScanStats {
            files_scanned: 0,
            files_skipped: 0,
            parse_errors: 0,
            duration_ms: 0,
            rules_run: 0,
        },
        errors: vec![],
    })
}