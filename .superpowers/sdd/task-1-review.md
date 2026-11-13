Spec compliance: ✅

- [Workspace Cargo.toml]: met - workspace root with 8 members as specified (vulncult-cli, vulncult-core, vulncult-rules, vulncult-lang-rust, vulncult-lang-js, vulncult-lang-python, vulncult-api, vulncult-config)
- [vulncult-cli Cargo.toml]: met - contains clap 4.5 with derive+env features, anyhow 1.0, and 5 path dependencies to other crates
- [main.rs]: met - entry point using Cli::parse(), prints "vulncult-cli"
- [commands.rs]: met - Commands enum with Auth, Init, Scan, Rules subcommands; AuthCmd with Login/Status/Logout; ScanCmd with path, profile, push, exclude; RulesCmd with List/Show; Profile enum Quick/Full(Crypto/Auth/Secrets) with #[default] on Full; OutputFormat enum Human/Json/Sarif
- [output.rs]: met - OutputFormatter trait defined
- [cli_help.rs]: met - test cli_help_shows_all_commands passes, verifies "--help" stdout contains "scan"
- [config stub]: met - vulncult-config crate with Profile and OutputFormat enums, ScanConfig, RulesConfig, OutputConfig, ApiConfig, Config struct with defaults

Test passes: ✅
- `cargo test -p vulncult-cli cli_help` passes (1 passed, 0 failed)

Task quality: Approved

Overall: PASS