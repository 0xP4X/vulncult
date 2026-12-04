# VulnCult Claude Code plugin

This local plugin adds VulnCult assessment and reporting tools to Claude Code.

## Requirements

- A VulnCult account with an active subscription.
- An API key with `assess` and `reports` scopes.
- Python 3 with the MCP SDK:

```bash
python3 -m pip install -r server/requirements.txt
```

## Load the plugin

From the repository:

```bash
claude --plugin-dir /absolute/path/to/vulncult/claude-plugin
```

Claude Code prompts for the API URL and a sensitive API key. The default API URL is `http://127.0.0.1:8099`.

## Commands

```text
/vulncult:status [host]                     every site's grade, trend and first fixes
/vulncult:assess <url> [profile] [authorization-reference]
/vulncult:triage
/vulncult:verify-fix <base-run-id> <current-run-id>
/vulncult:proof <run-id> [share]            signed, tamper-evident proof
/vulncult:compliance [all]                  Regulator Autopilot coverage
```

## Tools

The plugin exposes tools under this prefix:

```text
mcp__plugin_vulncult_api__
```

They include scanning, reports, briefs, comparisons, advisories, signed proof and `check_exposure`, which lists the sites whose latest scan detected a software version a given CVE affects (version-based, not proven; full-report plan).

The plugin runs the server locally over stdio. To use the hosted endpoint instead, connect to `https://vulncult.fly.dev/mcp` with your API key as a bearer token (`vulncult mcp setup` prints the command). The server never sends raw response evidence to the model by default. A scan requires explicit authorization and a traceable authorization reference.

The same features are in the terminal through the `vulncult` CLI (`vulncult mcp setup` prints the connection commands). See `docs/06-AI-AND-MCP.md` in the repository for the full security model.
