mod commands;
mod output;

use clap::Parser;
use commands::Cli;

fn main() {
    let _cli = Cli::parse();
    println!("vulncult-cli");
}
