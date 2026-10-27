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

The Django ASGI application can expose the same tools at `/mcp` over Streamable HTTP. Install the root requirements, then start with `VV_MCP_REMOTE=1`. Clients send `Authorization: Bearer <api-key>` on every request. Set `VV_MCP_HOST` to the public hostname and `VV_MCP_API_URL` to the internal API base. Terminate TLS at the proxy. See `docs/06-AI-AND-MCP.md` for the security model.

## Tools

- `list_modules`
- `scan_target`
- `list_scans`
- `get_scan`
- `get_assessment_brief`
- `compare_scans`
- `search_advisories`
- `get_advisory`
- `get_usage`

Raw response evidence is not returned by `get_scan` or `scan_target`. Use the brief and comparison tools for AI-client review.
