use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

const AFTER_HELP: &str = "\
Quick start:
  vulncult login                                   # paste an API key (assess + reports scopes)
  vulncult scan https://app.example.com --auth-ref TICKET-42
  vulncult status                                  # every site's grade and trend
  vulncult proof latest --share                    # signed, tamper-evident receipt
  vulncult scan ./src                              # local code scan (SAST)

CI gate:
  vulncult scan https://staging.example.com --auth-ref CI --fail-on C   # exit 1 below grade C

Environment: VULNCULT_API_KEY, VULNCULT_API_URL, NO_COLOR";

#[derive(Parser, Debug)]
#[command(name = "vulncult", version, about = "Evidence-based security grades, signed proof and compliance from your terminal", after_help = AFTER_HELP)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
    /// Output format for scan results
    #[arg(global = true, short, long)]
    pub format: Option<OutputFormat>,
    /// Shorthand for --format json
    #[arg(global = true, long)]
    pub json: bool,
    /// VulnCult API URL (default: config, then VULNCULT_API_URL, then https://vulncult.fly.dev)
    #[arg(global = true, long, env = "VULNCULT_API_URL")]
    pub endpoint: Option<String>,
    /// Disable colour
    #[arg(global = true, long)]
    pub no_color: bool,
    /// Config file path
    #[arg(global = true, long)]
    pub config: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Sign in with an API key (stored in the OS keyring)
    Login {
        /// Read the key from stdin instead of prompting
        #[arg(long)]
        key_stdin: bool,
    },
    /// Remove the stored API key from this machine
    Logout,
    /// Show the signed-in key, scopes and monthly usage
    Whoami,
    /// Scan a website (URL) or local source code (path)
    Scan(ScanCmd),
    /// Every site you assess: grade, trend and last scan
    Status,
    /// List saved scans
    Runs {
        /// Only this host or URL
        target: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show a report: run id, `latest`, or a host for its latest scan
    Report {
        #[arg(default_value = "latest")]
        run: String,
        /// How many fixes to list
        #[arg(long, default_value_t = 10)]
        top: usize,
    },
    /// Review brief for a run: why each item matters, how to fix and verify
    Brief {
        #[arg(default_value = "latest")]
        run: String,
    },
    /// Compare two runs, or the last two scans of a host
    Diff {
        /// Base run id, or a host to compare its last two scans
        base: String,
        /// Current run id
        current: Option<String>,
    },
    /// Signed ledger receipt for a run, verified on this machine
    Proof {
        #[arg(default_value = "latest")]
        run: String,
        /// Create a public proof link for auditors or customers
        #[arg(long)]
        share: bool,
        /// Save the receipt JSON to a file
        #[arg(long)]
        save: Option<String>,
    },
    /// Verify a receipt file, a /verify/<token> link, or `-` for stdin
    Verify {
        source: String,
        /// Pin VulnCult's public key (base64url) instead of fetching the key list
        #[arg(long)]
        key: Option<String>,
    },
    /// Regulator Autopilot: compliance requirements overdue or missing evidence
    Compliance {
        /// Also list register sections still to record
        #[arg(long)]
        all: bool,
    },
    /// Search the advisory catalogue (CVE, product, keyword)
    Advisories {
        #[arg(default_value = "")]
        query: String,
        #[arg(long)]
        severity: Option<String>,
        /// Only known-exploited (CISA KEV)
        #[arg(long)]
        kev: bool,
        #[arg(long, default_value_t = 15)]
        limit: usize,
    },
    /// One advisory by CVE id
    Advisory { cve: String },
    /// Which of your sites may run a version a CVE affects
    Exposure { cve: String },
    /// Connect VulnCult to Claude Code or another MCP client
    #[command(subcommand)]
    Mcp(McpCmd),
    /// Check the API, key, scopes, quota, ledger and MCP endpoint
    Doctor,
    /// Print shell completions (bash, zsh, fish, powershell, elvish)
    Completions { shell: clap_complete::Shell },
    /// Create a vulncult.toml for local code scans
    Init,
    #[command(subcommand)]
    /// Local code-scan rules
    Rules(RulesCmd),
    /// (old) use `login`, `whoami`, `logout`
    #[command(subcommand, hide = true)]
    Auth(AuthCmd),
    /// (old) use `scan <url>`
    #[command(hide = true)]
    ScanUrl(ScanCmd),
}

#[derive(Subcommand, Debug)]
pub enum McpCmd {
    /// Print the commands that connect an MCP client to VulnCult
    Setup {
        /// Use the local stdio server from a repository checkout instead of the hosted one
        #[arg(long)]
        local: bool,
        /// Path to the vulncult repository (with --local)
        #[arg(long)]
        repo: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum AuthCmd {
    Login,
    Status,
    Logout,
}

#[derive(Args, Debug)]
pub struct ScanCmd {
    /// https://… to assess a website, or a path for a local code scan
    #[arg(default_value = ".")]
    pub target: String,
    /// Web profile: full, free, web, transport, exposure, email, edge, infrastructure, php, network, ai_code, active, comprehensive
    #[arg(long, default_value = "full")]
    pub profile: String,
    /// Your authorization reference (required for anything but localhost)
    #[arg(long, visible_alias = "authorization-reference")]
    pub auth_ref: Option<String>,
    /// Who authorized the assessment
    #[arg(long, visible_alias = "authorization-contact")]
    pub auth_contact: Option<String>,
    /// Exit 1 when the grade is below this (A-F) or a proven finding is at least this severe (critical, high, medium, low)
    #[arg(long)]
    pub fail_on: Option<String>,
    /// Session cookies for an authenticated scan, as JSON {"name":"value"}
    #[arg(long)]
    pub auth_cookies: Option<String>,
    /// Extra headers for an authenticated scan, as JSON {"Header":"value"}
    #[arg(long)]
    pub auth_headers: Option<String>,
    /// Basic auth as user:password
    #[arg(long)]
    pub auth_basic: Option<String>,
    /// Bearer token for an authenticated scan
    #[arg(long)]
    pub auth_bearer: Option<String>,
    /// (code scan) exclude glob patterns
    #[arg(long)]
    pub exclude: Vec<String>,
}

#[derive(Subcommand, Debug)]
pub enum RulesCmd {
    List,
    Show { rule_id: String },
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Human,
    Json,
    Sarif,
}
