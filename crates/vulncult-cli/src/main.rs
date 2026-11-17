mod commands;
mod output;

use clap::Parser;
use commands::{Cli, Commands, handle_auth, handle_scan, handle_scan_url, handle_rules, handle_init};
use vulncult_config::Config;

pub fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let overrides = cli
        .config
        .map(|p| vulncult_config::CliOverrides {
            config_file: Some(p),
            ..Default::default()
        })
        .unwrap_or_default();
    let config = Config::load(overrides)?;

    match cli.command {
        Commands::Auth(cmd) => handle_auth(cmd, &config.api)?,
        Commands::Init => handle_init()?,
        Commands::Scan(cmd) => handle_scan(cmd, &config.api, &config.rules, cli.format)?,
        Commands::ScanUrl(cmd) => handle_scan_url(cmd, &config.api, cli.format)?,
        Commands::Rules(cmd) => handle_rules(cmd)?,
    }

    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(2);
    }
}
