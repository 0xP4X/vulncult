# VulnCult MCP server

This is a thin launcher for the MCP server bundled with the Claude Code plugin. The implementation lives in `claude-plugin/server/vulncult_mcp.py`.

## Run

```bash
python3 -m pip install -r claude-plugin/server/requirements.txt
export VULNCULT_API_URL="http://127.0.0.1:8099"
export VULNCULT_API_KEY="vc_live_your_key"
python3 mcp_server/server.py
```

The launcher uses stdio and does not open a network port. It calls the VulnCult API with the configured key. A scan requires `authorized=true` and a non-empty authorization reference.

## Remote HTTP

The hosted service exposes the same tools at `https://vulncult.fly.dev/mcp` over Streamable HTTP:

```bash
claude mcp add --transport http vulncult https://vulncult.fly.dev/mcp --header "Authorization: Bearer $VULNCULT_API_KEY"
```

To self-host it, install the root requirements and start the Django ASGI application with `VV_MCP_REMOTE=1`. Clients send `Authorization: Bearer <api-key>` on every request. Add the public hostname to `VV_ALLOWED_HOSTS`; tools call the API through `VV_SITE_URL` (override with `VV_MCP_API_URL`). Terminate TLS at the proxy. See `docs/06-AI-AND-MCP.md` for the security model.

## Tools

- `list_modules`
- `scan_target`
- `list_scans`
- `get_scan`
- `check_exposure`
- `get_assessment_brief`
- `compare_scans`
- `search_advisories`
- `get_advisory`
- `get_usage`
- `security_status`
- `target_history`
- `get_proof`
- `share_proof`
- `verify_receipt`
- `compliance_status`

Raw response evidence is not returned by `get_scan` or `scan_target`. Use the brief and comparison tools for AI-client review.
