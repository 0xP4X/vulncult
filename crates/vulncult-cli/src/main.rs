mod cli;
mod client;
mod cloud;
mod commands;
mod receipt;
mod ui;

use clap::{CommandFactory, Parser};
use cli::{AuthCmd, Cli, Commands, McpCmd, OutputFormat, ScanCmd};
use client::Api;
use serde_json::{json, Value};
use vulncult_config::Config;

fn endpoint(cli_endpoint: Option<String>, config: &Config) -> String {
    if let Some(e) = cli_endpoint.filter(|e| !e.trim().is_empty()) {
        return e;
    }
    config.api.endpoint.clone()
}

fn auth_extras(cmd: &ScanCmd) -> anyhow::Result<Value> {
    let mut extra = json!({});
    if let Some(c) = &cmd.auth_cookies {
        extra["auth_cookies"] = serde_json::from_str(c).map_err(|_| anyhow::anyhow!("--auth-cookies must be a JSON object"))?;
    }
    if let Some(h) = &cmd.auth_headers {
        extra["auth_headers"] = serde_json::from_str(h).map_err(|_| anyhow::anyhow!("--auth-headers must be a JSON object"))?;
    }
    if let Some(b) = &cmd.auth_basic {
        let (user, pass) = b.split_once(':').ok_or_else(|| anyhow::anyhow!("--auth-basic must be user:password"))?;
        extra["auth_basic"] = json!([user, pass]);
    }
    if let Some(t) = &cmd.auth_bearer {
        extra["auth_bearer"] = json!(t);
    }
    Ok(extra)
}

fn scan(cmd: ScanCmd, api: &Api, config: &Config, format: Option<OutputFormat>, json_out: bool) -> anyhow::Result<i32> {
    if cmd.target.starts_with("http://") || cmd.target.starts_with("https://") {
        let opts = cloud::ScanOptions {
            profile: cmd.profile.clone(),
            authorization_reference: cmd.auth_ref.clone(),
            authorization_contact: cmd.auth_contact.clone(),
            fail_on: cmd.fail_on.clone(),
            json: json_out,
            auth: auth_extras(&cmd)?,
        };
        return cloud::scan_url(api, &cmd.target, opts);
    }
    if !std::path::Path::new(&cmd.target).exists() && cmd.target.contains('.') && !cmd.target.contains('/') {
        anyhow::bail!("`{}` is not a local path. To scan a website, include the scheme: https://{}", cmd.target, cmd.target);
    }
    commands::handle_scan(cmd.target.into(), cmd.exclude, &config.rules, format)?;
    Ok(0)
}

pub fn run() -> anyhow::Result<i32> {
    let cli = Cli::parse();
    ui::init(cli.no_color);

    let overrides = vulncult_config::CliOverrides { config_file: cli.config.clone(), ..Default::default() };
    let config = Config::load(overrides)?;
    let json_out = cli.json || cli.format == Some(OutputFormat::Json);
    let format = if cli.json { Some(OutputFormat::Json) } else { cli.format };
    let endpoint = endpoint(cli.endpoint.clone(), &config);
    let api = Api::new(&endpoint, client::load_key())?;

    let code = match cli.command {
        Commands::Login { key_stdin } => cloud::login(&endpoint, key_stdin).map(|_| 0)?,
        Commands::Logout => cloud::logout().map(|_| 0)?,
        Commands::Whoami => cloud::whoami(&api, json_out).map(|_| 0)?,
        Commands::Auth(AuthCmd::Login) => cloud::login(&endpoint, false).map(|_| 0)?,
        Commands::Auth(AuthCmd::Status) => cloud::whoami(&api, json_out).map(|_| 0)?,
        Commands::Auth(AuthCmd::Logout) => cloud::logout().map(|_| 0)?,
        Commands::Scan(cmd) | Commands::ScanUrl(cmd) => scan(cmd, &api, &config, format, json_out)?,
        Commands::Status => cloud::status(&api, json_out).map(|_| 0)?,
        Commands::Runs { target, limit } => cloud::runs(&api, target.as_deref(), limit, json_out).map(|_| 0)?,
        Commands::Report { run, top } => cloud::report(&api, &run, json_out, top).map(|_| 0)?,
        Commands::Brief { run } => cloud::brief(&api, &run, json_out).map(|_| 0)?,
        Commands::Diff { base, current } => cloud::diff(&api, &base, current.as_deref(), json_out).map(|_| 0)?,
        Commands::Proof { run, share, save } => cloud::proof(&api, &run, share, save.as_deref(), json_out)?,
        Commands::Verify { source, key } => cloud::verify(&api, &source, key.as_deref(), json_out)?,
        Commands::Compliance { all } => cloud::compliance(&api, all, json_out)?,
        Commands::Advisories { query, severity, kev, limit } => {
            cloud::advisories(&api, &query, severity.as_deref(), kev, limit, json_out).map(|_| 0)?
        }
        Commands::Advisory { cve } => cloud::advisory(&api, &cve, json_out).map(|_| 0)?,
        Commands::Exposure { cve } => cloud::exposure(&api, &cve, json_out).map(|_| 0)?,
        Commands::Mcp(McpCmd::Setup { local, repo }) => cloud::mcp_setup(&api, local, repo.as_deref()).map(|_| 0)?,
        Commands::Doctor => cloud::doctor(&api)?,
        Commands::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "vulncult", &mut std::io::stdout());
            0
        }
        Commands::Init => commands::handle_init().map(|_| 0)?,
        Commands::Rules(cmd) => commands::handle_rules(cmd).map(|_| 0)?,
    };
    Ok(code)
}

fn main() {
    // Exit quietly when output is piped into `head` and the pipe closes.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    match run() {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("{} {err:#}", ui::red("error:"));
            std::process::exit(2);
        }
    }
}
