use clap::{Parser, Subcommand, Args, ValueEnum};
use std::path::PathBuf;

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