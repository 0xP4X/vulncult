mod commands;
mod output;

use clap::Parser;
use commands::Cli;

pub fn run() -> anyhow::Result<()> {
    let _cli = Cli::parse();
    println!("vulncult-cli");
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(2);
    }
}
