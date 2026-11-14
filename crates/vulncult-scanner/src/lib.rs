//! Scanner orchestration - parallel file scanning with rule engine.

use vulncult_core::{discovery, parser, ScanResult, ScanStats, ScanError, Finding, ParsedFile};
use vulncult_config::Config;
use vulncult_rules::RuleRegistry;
use std::time::Instant;
use rayon::prelude::*;

pub fn scan(root: &std::path::Path, config: &Config, registry: &vulncult_rules::RuleRegistry) -> anyhow::Result<ScanResult> {
    let start = Instant::now();

    let files = discovery::discover_files(config, root)?;

    // Parallel scan using rayon
    let results: Vec<_> = files.par_iter()
        .map(|entry| {
            match parser::parse_file(entry) {
                Ok(parsed) => {
                    let file_findings: Vec<vulncult_rules::Finding> = registry.run(&parsed);
                    // Convert to core findings
                    let core_findings: Vec<Finding> = file_findings.into_iter().map(Into::into).collect();
                    Some(core_findings)
                }
                Err(_) => None,
            }
        })
        .collect();

    // Aggregate results
    let mut findings = Vec::new();
    let mut parse_errors = 0;
    let mut files_skipped = 0;

    for result in results {
        match result {
            Some(file_findings) => {
                findings.extend(file_findings);
            }
            None => {
                parse_errors += 1;
            }
        }
    }

    let files_scanned = files.len() - parse_errors;

    Ok(ScanResult {
        findings,
        stats: ScanStats {
            files_scanned,
            files_skipped: 0,
            parse_errors,
            duration_ms: start.elapsed().as_millis() as u64,
            rules_run: registry.all_rules().len(),
        },
        errors: vec![],
    })
}