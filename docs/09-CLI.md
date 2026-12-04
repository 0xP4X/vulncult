# VulnCult CLI

`vulncult` puts your VulnCult account in the terminal: evidence-based grades for every site you assess, what changed since the last scan, signed proof you can hand to an auditor, regulator coverage, and a local code scanner. It speaks the same API as the web app and the MCP server, so a scan started anywhere shows up everywhere.

## Install

Build from source with a current stable Rust toolchain (Linux, macOS and Windows):

```bash
git clone https://github.com/0xP4X/vulncult && cd vulncult
cargo install --path crates/vulncult-cli --locked
vulncult --version
```

Shell completions:

```bash
vulncult completions zsh > "${fpath[1]}/_vulncult"     # zsh
vulncult completions bash > ~/.local/share/bash-completion/completions/vulncult
vulncult completions fish > ~/.config/fish/completions/vulncult.fish
```

## Sign in

Create an API key under **Account → API access** with the `assess` and `reports` scopes, then:

```bash
vulncult login            # paste the key; it is checked with a read-only call
vulncult whoami           # key, scopes and monthly usage
vulncult doctor           # API, key, scopes, quota, ledger keys and MCP endpoint
```

The key is stored in your OS keyring, or in `~/.config/vulncult/credentials` (mode 0600) when no keyring is available. In CI, set `VULNCULT_API_KEY` instead. `VULNCULT_API_URL` or `--endpoint` points the CLI at another server, such as a local development instance.

## Scan a website

```bash
vulncult scan https://app.example.com --auth-ref TICKET-42
```

Only scan sites you own or have written permission to test. Anything except localhost needs `--auth-ref`, your authorization reference; it is recorded with the report. The result shows:

- the grade (A–F) and score, from proven exposures first, with hardening gaps capped so missing headers alone never fail a site;
- no grade at all when the scan could not see enough (a firewall challenge, a redirect to another host, access control), because an incomplete scan proves nothing;
- the ranked fixes, the change since your last scan of that host, your A/B streak and the score history;
- the report link and its signed ledger entry.

Profiles: `full` (default), `free`, `web`, `transport`, `exposure`, `email`, `edge`, `infrastructure`, `php`, `network`, `ai_code`, `active`, `comprehensive`. Authenticated scans take `--auth-cookies`, `--auth-headers`, `--auth-basic user:pass` or `--auth-bearer`.

## Gate a pipeline

`--fail-on` turns a scan into a CI check. The command exits 1 when the gate fails, 2 on an error and 0 otherwise.

```bash
vulncult scan https://staging.example.com --auth-ref CI-$BUILD --fail-on C        # grade below C fails
vulncult scan https://staging.example.com --auth-ref CI-$BUILD --fail-on high     # any proven high or critical fails
```

An ungraded scan fails a grade gate, so a firewall that blocks the scanner cannot turn a pipeline green.

## Your portfolio

```bash
vulncult status                       # every site: grade, score, history, trend
vulncult runs app.example.com         # scans of one host
vulncult report latest                # latest report; also a run id or a host
vulncult brief latest                 # why each item matters, how to fix and verify it
vulncult diff app.example.com         # last two scans of a host: fixed, new, unchanged
vulncult diff <base-id> <current-id>
```

## Signed proof

Every saved assessment is signed into VulnCult's ledger (Ed25519, hash-chained, checkpointed).

```bash
vulncult proof latest                         # fetch the receipt and verify it on this machine
vulncult proof latest --share                 # public proof link for an auditor or customer
vulncult proof latest --save receipt.json
vulncult verify receipt.json                  # anyone can check it, no account needed
vulncult verify https://vulncult.fly.dev/verify/<token>
vulncult verify receipt.json --key <base64url public key>   # trust nothing but the maths
```

Verification checks that the body is canonical, that its SHA-256 is the entry hash, that the key id matches a published key, and that the signature is valid. It exits 1 when any check fails.

## Regulator Autopilot

```bash
vulncult compliance          # framework requirements overdue or without a VulnCult scan
vulncult compliance --all    # also the register requirements your organization still has to record
```

It exits 1 while any VulnCult-tested requirement is overdue or has no evidence, so it can run on a schedule. Until a compliance framework is available it says so and exits 0.

## Advisories

```bash
vulncult advisories openssl --kev       # known-exploited only
vulncult advisory CVE-2024-3094
vulncult exposure CVE-2021-41773        # which of your sites may be affected
```

`vulncult exposure` lists each of your sites whose latest scan detected a version in the CVE's affected range, with the detected version, its confidence and the fixed version. Matches are version-based, not proven; confirm the running version before acting. It needs the full-report plan. `vulncult report` also shows a Possible known vulnerabilities section, KEV matches first.

## Local code scan

```bash
vulncult scan ./src                      # Rust, JavaScript and TypeScript rules
vulncult scan . --format sarif > vulncult.sarif
vulncult rules list
vulncult init                            # writes vulncult.toml
```

## Connect an AI assistant

```bash
vulncult mcp setup           # hosted MCP endpoint: commands for Claude Code and .mcp.json
vulncult mcp setup --local --repo /path/to/vulncult
```

The MCP server offers the same features as tools: `security_status`, `scan_target`, `list_scans`, `get_scan`, `get_assessment_brief`, `compare_scans`, `target_history`, `check_exposure`, `get_proof`, `share_proof`, `verify_receipt`, `compliance_status`, `search_advisories`, `get_advisory`, `get_usage` and `list_modules`.

## Output

| Flag | Effect |
| --- | --- |
| `--json` | Machine-readable output for every command |
| `--format sarif` | SARIF 2.1.0 for local code scans |
| `--no-color` | Plain output; `NO_COLOR` and pipes do the same |
| `--endpoint URL` | Another VulnCult server |
