# VulnCult CLI

The VulnCult CLI (`vulncult`) is a local SAST scanner that runs security analysis on your codebase with full source context. It integrates with your VulnCult account for finding management and evidence-backed reports.

## Installation

```bash
# Cargo (from source)
cargo install --git https://github.com/vulncult/vulncult --locked vulncult-cli

# macOS (Homebrew)
brew install vulncult/tap/vulncult

# Linux (Binary)
curl -L -o vulncult https://github.com/vulncult/vulncult/releases/latest/download/vulncult-linux-amd64 && chmod +x vulncult && sudo mv vulncult /usr/local/bin/

# Windows (Scoop)
scoop bucket add vulncult https://github.com/vulncult/scoop-bucket && scoop install vulncult

# Docker
docker run --rm -v $(pwd):/workspace ghcr.io/vulncult/vulncult:latest scan /workspace
```

## Quick Start

```bash
# 1. Install the CLI (see above)

# 2. Authenticate with your API key
vulncult auth login

# 3. Run a scan
vulncult scan ./your-project

# 4. Review findings locally or push to account
vulncult scan ./your-project --push
```

## Commands

### `vulncult auth` — Authentication

Manage your API credentials.

```bash
# Login with API key (prompts for key)
vulncult auth login

# Check authentication status
vulncult auth status

# Logout (removes stored credentials)
vulncult auth logout
```

**Options:**
- `-f, --format <FORMAT>` — Output format: `human`, `json` (default: `human`)
- `--config <CONFIG>` — Config file path

---

### `vulncult scan` — Run Security Scan

Scan a local codebase for security issues.

```bash
# Quick scan (fast profile)
vulncult scan ./my-project --profile quick

# Full scan with push to account
vulncult scan ./my-project --profile full --push

# Scan with SARIF output for CI/CD
vulncult scan . --format sarif --output results.sarif

# JSON output for tooling
vulncult scan . --format json

# Scan specific path
vulncult scan /path/to/project

# Exclude patterns
vulncult scan . --exclude "tests/**" --exclude "vendor/**"
```

**Arguments:**
- `[PATH]` — Path to scan (default: `.`)

**Options:**
- `--profile <PROFILE>` — Scan profile: `quick`, `full`, `crypto`, `auth`, `secrets` (default: `full`)
- `--push` — Push findings to VulnCult account (requires authentication)
- `--exclude <EXCLUDE>` — Exclude patterns (glob), can be repeated
- `-f, --format <FORMAT>` — Output format: `human`, `json`, `sarif` (default: `human`)
- `--config <CONFIG>` — Config file path

**Scan Profiles:**
- `quick` — Fast scan, core rules only
- `full` — All rules (default)
- `crypto` — Cryptographic weakness rules only
- `auth` — Authentication/authorization rules only
- `secrets` — Secret detection rules only

---

### `vulncult rules` — Rule Management

List and inspect available rules (coming soon).

```bash
# List all rules
vulncult rules list

# Show rule details
vulncult rules show RUST-CRYPTO-001
```

---

### `vulncult init` — Initialize Configuration

Create a default configuration file in the current directory.

```bash
vulncult init
```

---

## Global Options

| Option | Description |
|--------|-------------|
| `-f, --format <FORMAT>` | Output format: `human`, `json`, `sarif` |
| `--config <CONFIG>` | Path to config file |
| `-h, --help` | Print help |
| `-V, --version` | Print version |

## Output Formats

### Human (default)
Colored, readable output for terminals.

### JSON
Machine-readable output for tooling:
```json
{
  "findings": [
    {
      "rule_id": "RUST-CRYPTO-001",
      "file": "src/keys.rs",
      "range": { "start_line": 10, "start_col": 5, "end_line": 10, "end_col": 45 },
      "severity": "high",
      "message": "Hardcoded cryptographic key detected",
      "snippet": "const KEY: [u8; 32] = [0x1a, 0x2b, ...];",
      "remediation": "Load keys from environment variables or a key management system."
    }
  ],
  "summary": { "high": 1, "medium": 0, "low": 0, "info": 0 }
}
```

### SARIF
Standard format for CI/CD integration (GitHub Code Scanning, GitLab SAST, etc.):
```bash
vulncult scan . --format sarif --output results.sarif
```

## CI/CD Integration

### GitHub Actions
```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run VulnCult scan
        run: |
          curl -L -o vulncult https://github.com/vulncult/vulncult/releases/latest/download/vulncult-linux-amd64
          chmod +x vulncult
          ./vulncult scan . --format sarif --output results.sarif
        env:
          VULNCULT_API_KEY: ${{ secrets.VULNCULT_API_KEY }}
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

### GitLab CI
```yaml
security_scan:
  stage: test
  image: rust:latest
  before_script:
    - cargo install --git https://github.com/vulncult/vulncult --locked vulncult-cli
  script:
    - vulncult scan . --format sarif --output results.sarif
  artifacts:
    reports:
      sast: results.sarif
```

## Configuration

Create a `vulncult.toml` in your project root:

```toml
# vulncult.toml
[scan]
profile = "full"
exclude = ["tests/**", "vendor/**", "target/**"]
format = "human"

[push]
enabled = true
```

Run with:
```bash
vulncult scan --config vulncult.toml
```

## Environment Variables

| Variable | Description |
|----------|-------------|
| `VULNCULT_API_KEY` | API key for authentication (alternative to `auth login`) |
| `VULNCULT_API_URL` | Custom API endpoint (default: `https://vulncult.fly.dev`) |

## Supported Languages

Currently supports:
- **Rust** — Full SAST with tree-sitter parsing
- More languages coming soon

## Rule Categories

| Category | Prefix | Description |
|----------|--------|-------------|
| Cryptography | `RUST-CRYPTO-*` | Hardcoded keys, weak algorithms, ECB mode, static IVs, insecure RNG |
| Secrets | `RUST-SECRETS-*` | API keys, tokens, passwords in source code |
| Authentication | `RUST-AUTH-*` | Missing auth checks, weak session handling |
| More | | Additional categories in development |

## Troubleshooting

**Authentication fails:**
- Verify API key is correct: `vulncult auth status`
- Check API key has not expired
- Ensure network access to `vulncult.fly.dev`

**Scan finds nothing:**
- Try `--profile full` for comprehensive scan
- Check language support for your codebase
- Verify file extensions are recognized

**Push fails:**
- Run `vulncult auth status` to verify authentication
- Check API key permissions
- Review network connectivity

## Getting Help

```bash
# General help
vulncult --help

# Command-specific help
vulncult auth --help
vulncult scan --help
vulncult rules --help
```

- Documentation: https://vulncult.fly.dev/docs
- GitHub: https://github.com/vulncult/vulncult
- Issues: https://github.com/vulncult/vulncult/issues