mod commands;
mod output;

use clap::Parser;
use commands::{Cli, Commands};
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
        Commands::Auth(cmd) => commands::handle_auth(cmd, &config.api)?,
        Commands::Init => println!("Init command - not yet implemented"),
        Commands::Scan(_) => println!("Scan command - not yet implemented"),
        Commands::Rules(_) => println!("Rules command - not yet implemented"),
    }

    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(2);
    }
}
