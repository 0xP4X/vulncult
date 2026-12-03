//! Local source-code scanning (SAST) and its rules.

use crate::cli::{OutputFormat, RulesCmd};
use std::path::PathBuf;
use vulncult_config::{Config, Language, Severity};
use vulncult_core::{discover_files, parse_file, ScanStats};
use vulncult_rules::{Finding, RuleRegistry};
use vulncult_lang_rust::RUST_RULES;
use vulncult_lang_javascript::{JS_RULES, TS_RULES};

/// Handle the `vulncult scan` command.
pub fn handle_scan(path: PathBuf, exclude: Vec<String>, rules_cfg: &vulncult_config::RulesConfig, output_format: Option<OutputFormat>) -> Result<(), anyhow::Error> {
    if !path.exists() {
        anyhow::bail!("Path does not exist: {}", path.display());
    }

    // Discover files first to determine languages
    let mut config = Config::default();
    config.scan.exclude = exclude;
    let files = discover_files(&config, &path)?;
    eprintln!("Discovering files... {} files", files.len());

    // Build rule registry based on detected languages
    let mut registry = RuleRegistry::new(rules_cfg);

    // Check which languages are present
    let mut has_rust = false;
    let mut has_js_ts = false;

    for file_entry in &files {
        match file_entry.language {
            Language::Rust => has_rust = true,
            Language::JavaScript | Language::TypeScript => has_js_ts = true,
            _ => {}
        }
    }

    if has_rust {
        registry.register_rules(RUST_RULES.to_vec());
        eprintln!("Registered Rust rules");
    }
    if has_js_ts {
        registry.register_rules(JS_RULES.to_vec());
        registry.register_rules(TS_RULES.to_vec());
        eprintln!("Registered JavaScript/TypeScript rules");
    }

    // Parse and scan each file
    let mut all_findings = Vec::new();
    let mut stats = ScanStats::default();
    let start = std::time::Instant::now();

    for file_entry in files {
        match parse_file(&file_entry) {
            Ok(parsed) => {
                let findings = registry.run(&parsed);
                all_findings.extend(findings);
                stats.files_scanned += 1;
                stats.rules_run += registry.all_rules().len();
            }
            Err(e) => {
                stats.parse_errors += 1;
                eprintln!("Parse error in {}: {}", file_entry.path.display(), e);
            }
        }
    }

    stats.duration_ms = start.elapsed().as_millis() as u64;

    // Output findings
    let format = output_format.unwrap_or(OutputFormat::Human);
    match format {
        OutputFormat::Human => output_human(&all_findings, &stats)?,
        OutputFormat::Json => output_json(&all_findings, &stats)?,
        OutputFormat::Sarif => output_sarif(&all_findings, &stats, &path)?,
    }

    // Push to account if requested

    Ok(())
}

/// Output findings in human-readable format.
fn output_human(findings: &[Finding], stats: &ScanStats) -> Result<(), anyhow::Error> {
    eprintln!("\n=== Scan Results ===");
    eprintln!("Files scanned: {}", stats.files_scanned);
    eprintln!("Parse errors: {}", stats.parse_errors);
    eprintln!("Duration: {}ms", stats.duration_ms);
    eprintln!("Findings: {}\n", findings.len());

    for finding in findings {
        eprintln!("{:?} [{}] {}:{}", finding.severity, finding.rule_id, finding.file.display(), finding.range.start_line);
        eprintln!("  {}", finding.message);
        eprintln!("  {}", finding.snippet);
        eprintln!("  Fix: {}", finding.remediation);
        eprintln!();
    }
    Ok(())
}

/// Output findings in JSON format.
fn output_json(findings: &[Finding], stats: &ScanStats) -> Result<(), anyhow::Error> {
    let output = serde_json::json!({
        "findings": findings,
        "summary": {
            "files_scanned": stats.files_scanned,
            "parse_errors": stats.parse_errors,
            "duration_ms": stats.duration_ms,
            "total_findings": findings.len(),
        }
    });
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

/// Output findings in SARIF format.
fn output_sarif(findings: &[Finding], _stats: &ScanStats, _path: &std::path::Path) -> Result<(), anyhow::Error> {
    let results: Vec<serde_json::Value> = findings.iter().map(|f| {
        serde_json::json!({
            "ruleId": f.rule_id,
            "level": match f.severity {
                Severity::Critical => "error",
                Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low => "note",
                Severity::Info => "note",
            },
            "message": { "text": f.message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": f.file.to_string_lossy() },
                    "region": {
                        "startLine": f.range.start_line as i32,
                        "startColumn": f.range.start_col as i32,
                        "endLine": f.range.end_line as i32,
                        "endColumn": f.range.end_col as i32,
                    }
                }
            }],
            "properties": {
                "snippet": f.snippet,
                "remediation": f.remediation,
            }
        })
    }).collect();

    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "VulnCult",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://vulncult.fly.dev",
                    "rules": findings.iter().map(|f| serde_json::json!({
                        "id": f.rule_id,
                        "shortDescription": { "text": f.message },
                        "fullDescription": { "text": f.remediation },
                        "defaultConfiguration": { "level": match f.severity {
                            Severity::Critical => "error",
                            Severity::High => "error",
                            Severity::Medium => "warning",
                            Severity::Low => "note",
                            Severity::Info => "note",
                        }}
                    })).collect::<Vec<_>>()
                }
            },
            "results": results
        }]
    });
    println!("{}", serde_json::to_string_pretty(&sarif)?);
    Ok(())
}

/// Handle the `vulncult rules` subcommands.
pub fn handle_rules(cmd: RulesCmd) -> Result<(), anyhow::Error> {
    let mut registry = RuleRegistry::new(&vulncult_config::RulesConfig::default());
    registry.register_rules(RUST_RULES.to_vec());
    registry.register_rules(JS_RULES.to_vec());
    registry.register_rules(TS_RULES.to_vec());

    match cmd {
        RulesCmd::List => {
            println!("Available Rules:");
            for rule in registry.all_rules() {
                println!("  {} [{:?}] - {}", rule.id, rule.severity, rule.title);
            }
        }
        RulesCmd::Show { rule_id } => {
            if let Some(rule) = registry.all_rules().iter().find(|r| r.id == rule_id) {
                println!("Rule: {}", rule.id);
                println!("Title: {}", rule.title);
                println!("Severity: {:?}", rule.severity);
                println!("Languages: {:?}", rule.languages);
                println!("Tags: {:?}", rule.tags);
            } else {
                anyhow::bail!("Rule not found: {}", rule_id);
            }
        }
    }
    Ok(())
}

/// Handle the `vulncult init` command.
pub fn handle_init() -> Result<(), anyhow::Error> {
    let config = r#"# VulnCult Configuration
# See https://vulncult.fly.dev/docs/cli-reference for details

[scan]
# Profile: quick, full, crypto, auth, secrets
profile = "full"
# Exclude patterns (glob)
exclude = ["tests/**", "vendor/**", "target/**"]
# Output format: human, json, sarif
format = "human"

"#;

    std::fs::write("vulncult.toml", config)?;
    println!("Created vulncult.toml");
    Ok(())
}
