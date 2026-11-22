use clap::{Parser, Subcommand, Args, ValueEnum};
use std::path::PathBuf;
use vulncult_api::auth::AuthClient;
use vulncult_config::{Config, Language, Severity};
use vulncult_core::{discover_files, parse_file, ParsedFile, ScanStats};
use vulncult_rules::{RuleRegistry, Rule, Finding};
use vulncult_lang_rust::RUST_RULES;
use vulncult_lang_javascript::{JS_RULES, TS_RULES};

#[derive(Parser, Debug)]
#[command(name = "vulncult", version, about = "Local SAST scanner for VulnCult")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
    #[arg(global = true, short, long, help = "Output format")]
    pub format: Option<OutputFormat>,
    #[arg(global = true, long, help = "Config file path")]
    pub config: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    #[command(subcommand)]
    Auth(AuthCmd),
    Init,
    Scan(ScanCmd),
    ScanUrl(ScanUrlCmd),
    #[command(subcommand)]
    Rules(RulesCmd),
}

#[derive(Subcommand, Debug)]
pub enum AuthCmd {
    Login,
    Status,
    Logout,
}

#[derive(Args, Debug)]
pub struct ScanCmd {
    #[arg(default_value = ".")]
    pub path: PathBuf,
    #[arg(long, value_enum, default_value_t = Profile::Full)]
    pub profile: Profile,
    #[arg(long, help = "Push findings to VulnCult account")]
    pub push: bool,
    #[arg(long, help = "Exclude patterns (glob)")]
    pub exclude: Vec<String>,
}

#[derive(Args, Debug)]
pub struct ScanUrlCmd {
    #[arg(help = "Target URL to scan (e.g., https://example.com)")]
    pub target: String,
    #[arg(long, value_enum, default_value_t = WebProfile::Full)]
    pub profile: WebProfile,
    #[arg(long, help = "Push findings to VulnCult account")]
    pub push: bool,
    #[arg(long, help = "Authorization reference (required for non-loopback targets)")]
    pub authorization_reference: Option<String>,
    #[arg(long, help = "Authorization contact")]
    pub authorization_contact: Option<String>,
    #[arg(long, help = "Authentication cookies (JSON format: {\"name\":\"value\"})")]
    pub auth_cookies: Option<String>,
    #[arg(long, help = "Authentication headers (JSON format: {\"Header\":\"value\"})")]
    pub auth_headers: Option<String>,
    #[arg(long, help = "Basic auth credentials (format: username:password)")]
    pub auth_basic: Option<String>,
    #[arg(long, help = "Bearer token for authentication")]
    pub auth_bearer: Option<String>,
}

#[derive(ValueEnum, Clone, Copy, Default, Debug)]
pub enum WebProfile {
    #[default]
    Full,
    Free,
    Web,
    Transport,
    Exposure,
    Email,
    Edge,
    Infrastructure,
    Php,
    Network,
    AiCode,
    Active,
    Comprehensive,
}

#[derive(Subcommand, Debug)]
pub enum RulesCmd {
    List,
    Show { rule_id: String },
}

#[derive(ValueEnum, Clone, Copy, Default, Debug)]
pub enum Profile {
    Quick,
    #[default]
    Full,
    Crypto,
    Auth,
    Secrets,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum OutputFormat { Human, Json, Sarif }

/// Handle the `vulncult scan` command.
pub fn handle_scan(cmd: ScanCmd, api_cfg: &vulncult_config::ApiConfig, rules_cfg: &vulncult_config::RulesConfig, output_format: Option<OutputFormat>) -> Result<(), anyhow::Error> {
    let path = cmd.path;
    if !path.exists() {
        anyhow::bail!("Path does not exist: {}", path.display());
    }

    // Discover files first to determine languages
    let mut config = Config::default();
    config.scan.exclude = cmd.exclude.clone();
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
    if cmd.push {
        if let Some(key) = vulncult_api::auth::AuthClient::new()?.load_key()? {
            push_findings(api_cfg, &key, &all_findings)?;
        } else {
            anyhow::bail!("Not authenticated. Run 'vulncult auth login' first.");
        }
    }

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
fn output_sarif(findings: &[Finding], stats: &ScanStats, path: &std::path::Path) -> Result<(), anyhow::Error> {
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

/// Push findings to VulnCult account.
fn push_findings(api_cfg: &vulncult_config::ApiConfig, key: &str, findings: &[Finding]) -> Result<(), anyhow::Error> {
    let client = reqwest::blocking::Client::new();
    let url = format!("{}/api/v1/findings", api_cfg.endpoint.trim_end_matches('/'));

    let payload = serde_json::json!({
        "findings": findings.iter().map(|f| serde_json::json!({
            "rule_id": f.rule_id,
            "file": f.file.to_string_lossy(),
            "line": f.range.start_line,
            "column": f.range.start_col,
            "severity": format!("{:?}", f.severity).to_lowercase(),
            "message": f.message,
            "snippet": f.snippet,
            "remediation": f.remediation,
        })).collect::<Vec<_>>()
    });

    let resp = client.post(&url)
        .header("Authorization", format!("Bearer {}", key))
        .header("Content-Type", "application/json")
        .json(&payload)
        .send()?;

    if !resp.status().is_success() {
        anyhow::bail!("Failed to push findings: {}", resp.status());
    }

    println!("Findings pushed successfully");
    Ok(())
}

/// Handle the `vulncult scan-url` command.
pub fn handle_scan_url(cmd: ScanUrlCmd, api_cfg: &vulncult_config::ApiConfig, output_format: Option<OutputFormat>) -> Result<(), anyhow::Error> {
    // Validate target URL
    let target = cmd.target.trim();
    if target.is_empty() {
        anyhow::bail!("Target URL is required");
    }
    if !target.starts_with("http://") && !target.starts_with("https://") {
        anyhow::bail!("Target must start with http:// or https://");
    }

    // Check authentication (required for all scan-url requests)
    let mut api_key = None;
    if let Some(key) = vulncult_api::auth::AuthClient::new()?.load_key()? {
        api_key = Some(key);
    } else {
        anyhow::bail!("Not authenticated. Run 'vulncult auth login' first.");
    }

    // Build request
    let mut payload = serde_json::json!({
        "target": target,
        "authorized": true,
        "profile": format!("{:?}", cmd.profile).to_lowercase(),
    });

    if let Some(ref auth_ref) = cmd.authorization_reference {
        payload["authorization_reference"] = serde_json::Value::String(auth_ref.clone());
    }
    if let Some(ref auth_contact) = cmd.authorization_contact {
        payload["authorization_contact"] = serde_json::Value::String(auth_contact.clone());
    }

    // Add authentication parameters
    if let Some(ref auth_cookies) = cmd.auth_cookies {
        if let Ok(cookies) = serde_json::from_str::<serde_json::Value>(auth_cookies) {
            payload["auth_cookies"] = cookies;
        } else {
            anyhow::bail!("Invalid auth_cookies format. Expected JSON object.");
        }
    }
    if let Some(ref auth_headers) = cmd.auth_headers {
        if let Ok(headers) = serde_json::from_str::<serde_json::Value>(auth_headers) {
            payload["auth_headers"] = headers;
        } else {
            anyhow::bail!("Invalid auth_headers format. Expected JSON object.");
        }
    }
    if let Some(ref auth_basic) = cmd.auth_basic {
        if auth_basic.contains(':') {
            let parts: Vec<&str> = auth_basic.splitn(2, ':').collect();
            payload["auth_basic"] = serde_json::json!([parts[0], parts[1]]);
        } else {
            anyhow::bail!("Invalid auth_basic format. Expected username:password");
        }
    }
    if let Some(ref auth_bearer) = cmd.auth_bearer {
        payload["auth_bearer"] = serde_json::Value::String(auth_bearer.clone());
    }

    // Check if target is loopback (no auth reference needed)
    let is_loopback = target.contains("localhost") || target.contains("127.0.0.1") || target.contains("[::1]");
    if !is_loopback && cmd.authorization_reference.is_none() {
        anyhow::bail!("Authorization reference required for non-loopback targets. Use --authorization-reference");
    }

    eprintln!("Scanning {} with profile {:?}...", target, cmd.profile);

    // Make API request
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(180))
        .build()?;
    let url = format!("{}/api/v1/verify", api_cfg.endpoint.trim_end_matches('/'));

    let mut request = client.post(&url)
        .header("Content-Type", "application/json")
        .json(&payload);

    if let Some(key) = &api_key {
        request = request.header("Authorization", format!("Bearer {}", key));
    }

    let resp = request.send()?;

    if !resp.status().is_success() {
        let status = resp.status();
        let error_text = resp.text().unwrap_or_default();
        anyhow::bail!("Scan failed: {} - {}", status, error_text);
    }

    let report: serde_json::Value = resp.json()?;

    // Output results
    let format = output_format.unwrap_or(OutputFormat::Human);
    match format {
        OutputFormat::Human => output_human_url(&report, target)?,
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Sarif => {
            // Convert web report to SARIF
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }

    // Print summary
    if let Some(summary) = report.get("summary") {
        eprintln!("\n=== Scan Summary ===");
        eprintln!("Target: {}", target);
        eprintln!("Risk: {}", summary.get("risk").unwrap_or(&serde_json::Value::String("unknown".into())));
        eprintln!("Headline: {}", summary.get("headline").unwrap_or(&serde_json::Value::String("".into())));
        if let Some(counts) = summary.get("counts") {
            eprintln!("Total checks: {}", counts.get("total").unwrap_or(&serde_json::Value::Number(0.into())));
            eprintln!("Findings: {}", counts.get("findings").unwrap_or(&serde_json::Value::Number(0.into())));
            eprintln!("Affected: {}", counts.get("affected").unwrap_or(&serde_json::Value::Number(0.into())));
            eprintln!("Indicators: {}", counts.get("indicators").unwrap_or(&serde_json::Value::Number(0.into())));
            eprintln!("Passed: {}", counts.get("passed").unwrap_or(&serde_json::Value::Number(0.into())));
            eprintln!("Informational: {}", counts.get("informational").unwrap_or(&serde_json::Value::Number(0.into())));
        }
        eprintln!("Modules: {:?}", summary.get("modules").unwrap_or(&serde_json::Value::Array(vec![])));
    }

    // Print report URL if available
    if let Some(id) = report.get("id") {
        eprintln!("\nReport ID: {}", id);
        eprintln!("View at: https://vulncult.fly.dev/runs/{}", id);
    }

    Ok(())
}

/// Output web scan results in human-readable format.
fn output_human_url(report: &serde_json::Value, target: &str) -> Result<(), anyhow::Error> {
    println!("\n=== Web Scan Results for {} ===\n", target);

    if let Some(checks) = report.get("checks").and_then(|v| v.as_array()) {
        let mut findings = Vec::new();
        let mut passed = 0;

        for check in checks {
            let status = check.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
            let severity = check.get("severity").and_then(|v| v.as_str()).unwrap_or("info");
            let title = check.get("title").and_then(|v| v.as_str()).unwrap_or("Untitled");
            let summary = check.get("summary").and_then(|v| v.as_str()).unwrap_or("");
            let evidence = check.get("evidence");
            let recommendation = check.get("recommendation").and_then(|v| v.as_str()).unwrap_or("");
            let module = check.get("module").and_then(|v| v.as_str()).unwrap_or("core");

            if status == "fail" || status == "confirmed" || status == "warn" {
                findings.push((status, severity, title, summary, evidence, recommendation, module));
            } else if status == "pass" {
                passed += 1;
            }
        }

        println!("Findings: {} | Passed: {}\n", findings.len(), passed);

        for (status, severity, title, summary, evidence, recommendation, module) in findings {
            println!("[{}] [{}] ({}) {}", status.to_uppercase(), severity.to_uppercase(), module, title);
            if !summary.is_empty() {
                println!("  {}", summary);
            }
            if let Some(ev) = evidence {
                if let Some(obj) = ev.as_object() {
                    for (k, v) in obj {
                        println!("  {}: {}", k, v);
                    }
                }
            }
            if !recommendation.is_empty() {
                println!("  Fix: {}", recommendation);
            }
            println!();
        }
    }

    Ok(())
}

/// Handle the `vulncult rules` subcommands.
pub fn handle_rules(cmd: RulesCmd) -> Result<(), anyhow::Error> {
    let mut registry = RuleRegistry::new(&vulncult_config::RulesConfig::default());
    registry.register_rules(RUST_RULES.to_vec());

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

[push]
# Push findings to VulnCult account after scan
enabled = false
"#;

    std::fs::write("vulncult.toml", config)?;
    println!("Created vulncult.toml");
    Ok(())
}

/// Handle the `vulncult auth` subcommands.
pub fn handle_auth(cmd: AuthCmd, api_cfg: &vulncult_config::ApiConfig) -> Result<(), anyhow::Error> {
    let auth = AuthClient::new()?;
    match cmd {
        AuthCmd::Login => {
            println!("Enter your VulnCult API key:");
            let mut key = String::new();
            std::io::stdin().read_line(&mut key)?;
            let key = key.trim();
            if key.is_empty() {
                anyhow::bail!("API key cannot be empty");
            }
            validate_api_key(api_cfg, key)?;
            auth.save_key(key)?;
            println!("Logged in successfully");
        }
        AuthCmd::Status => {
            if let Some(key) = auth.load_key()? {
                println!("Authenticated");
                if let Ok(info) = fetch_account(api_cfg, &key) {
                    println!("Email: {}", info.email);
                    println!("Plan: {}", info.plan);
                    println!("Credits remaining: {}", info.credits_remaining);
                } else {
                    println!("API key: {}***", &key[..key.len().min(8)]);
                }
            } else {
                println!("Not authenticated");
            }
        }
        AuthCmd::Logout => {
            auth.delete_key()?;
            println!("Logged out");
        }
    }
    Ok(())
}

/// Validate an API key against `POST /api/v1/verify`.
fn validate_api_key(api_cfg: &vulncult_config::ApiConfig, key: &str) -> Result<(), anyhow::Error> {
    let client = reqwest::blocking::Client::new();
    let url = format!("{}/api/v1/verify", api_cfg.endpoint.trim_end_matches('/'));
    let resp = client.post(&url)
        .header("Authorization", format!("Bearer {}", key))
        .header("Content-Type", "application/json")
        .json(&serde_json::json!({
            "target": "https://example.com",
            "profile": "web",
            "authorized": true,
            "authorization_reference": "CLI-VERIFY"
        }))
        .send()?;
    if !resp.status().is_success() {
        anyhow::bail!("Invalid API key: {}", resp.status());
    }
    Ok(())
}

/// Fetch account info from `GET /api/account`.
fn fetch_account(api_cfg: &vulncult_config::ApiConfig, key: &str) -> Result<vulncult_api::AccountInfo, anyhow::Error> {
    let client = reqwest::blocking::Client::new();
    let url = format!("{}/api/account", api_cfg.endpoint.trim_end_matches('/'));
    let resp = client.get(&url)
        .header("Authorization", format!("Bearer {}", key))
        .send()?;
    if !resp.status().is_success() {
        anyhow::bail!("Failed to fetch account: {}", resp.status());
    }
    Ok(resp.json()?)
}
