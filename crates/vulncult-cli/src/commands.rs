use clap::{Parser, Subcommand, Args, ValueEnum};
use std::path::PathBuf;
use vulncult_api::auth::AuthClient;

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

/// Validate an API key against `POST /api/auth/verify`.
fn validate_api_key(api_cfg: &vulncult_config::ApiConfig, key: &str) -> Result<(), anyhow::Error> {
    let client = reqwest::blocking::Client::new();
    let url = format!("{}/api/auth/verify", api_cfg.endpoint.trim_end_matches('/'));
    let resp = client.get(&url)
        .header("Authorization", format!("Bearer {}", key))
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
