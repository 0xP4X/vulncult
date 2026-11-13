mod commands;
mod output;

use clap::Parser;
use commands::{Cli, Commands, AuthCmd};
use vulncult_config::Config;
use vulncult_api::auth::AuthClient;
use anyhow::Result;

pub fn run() -> Result<()> {
    let cli = Cli::parse();

    let config = Config::load(cli.config.map(|p| vulncult_config::CliOverrides {
        config_file: Some(p),
        ..Default::default()
    }).unwrap_or_default())?;

    match cli.command {
        Commands::Auth(cmd) => handle_auth(cmd, &config.api)?,
        Commands::Init => println!("Init command - not yet implemented"),
        Commands::Scan(_) => println!("Scan command - not yet implemented"),
        Commands::Rules(_) => println!("Rules command - not yet implemented"),
    }

    Ok(())
}

fn handle_auth(cmd: AuthCmd, api_cfg: &vulncult_config::ApiConfig) -> Result<()> {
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
            // Validate key via API /api/auth/verify
            validate_api_key(api_cfg, key)?;
            auth.save_key(key)?;
            println!("Logged in successfully");
        }
        AuthCmd::Status => {
            if let Some(key) = auth.load_key()? {
                println!("Authenticated");
                // In future: call /api/account to get AccountInfo
                println!("API key: {}***", &key[..key.len().min(8)]);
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

fn validate_api_key(api_cfg: &vulncult_config::ApiConfig, key: &str) -> Result<()> {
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

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(2);
    }
}