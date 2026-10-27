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
/vulncult:assess <url> [profile] [authorization-reference]
/vulncult:triage
/vulncult:verify-fix <base-run-id> <current-run-id>
```

## Tools

The plugin exposes tools under this prefix:

```text
mcp__plugin_vulncult_api__
```

The server is local and uses stdio. It never sends raw response evidence to the model by default. A scan requires explicit authorization and a traceable authorization reference.

See `docs/06-AI-AND-MCP.md` in the repository for the full security model.
