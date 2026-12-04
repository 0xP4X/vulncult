# AI and MCP integration

VulnCult is designed for evidence-grounded security work, not for autonomous exploitation. AI is useful when it helps an operator understand recorded evidence, plan remediation and verify a change. It is dangerous when it invents findings, decides scope or acts without review.

This document describes the current integration and the boundary around future model assistance.

## Design principle

The scanner is the source of truth.

1. The deterministic scanner records checks, status, severity, evidence, coverage and limitations.
2. The orchestrator ranks only the recorded checks and identifies modules that did not run.
3. The assessment brief restates that record in a compact, review-ready form.
4. The change review compares two runs without exposing raw evidence.
5. Claude Code or another MCP client can read those outputs through a scoped API key.

No generative model sits in the authoritative path. A brief cannot add a check, change a severity, create a CVE or declare an unrun module as passed.

## Deterministic outputs

### Assessment brief

`GET /api/v1/runs/<id>/brief`

The brief includes:

- target, profile, authorization state and report identifier;
- a short executive summary;
- risk and check counts;
- module coverage and skipped checks;
- ranked review items with why, remediation and verification guidance;
- an evidence manifest digest;
- explicit guardrails and limitations.

The brief intentionally omits raw response bodies, headers, cookies and other target content. Evidence digests allow two parties to confirm they are discussing the same record without moving sensitive content into a model context.

### Change review

`GET /api/v1/runs/<id>/compare/<base-id>`

The change review classifies checks as:

- **resolved** — actionable in the base run, now passing;
- **new** — actionable only in the current run;
- **regressed** — passing in the base run, actionable now;
- **worsened / improved** — actionable in both, with a severity change;
- **persisted** — actionable in both at the same severity;
- **removed** — present in the base run but missing now, which is a coverage change rather than a fix;
- **verification gap** — previously actionable, now unable to complete.

Both reports must belong to the same account and assess the same target.

## MCP server

The MCP server exposes the API as tools an MCP client can call. VulnCult hosts it over Streamable HTTP at `https://vulncult.fly.dev/mcp` (API-key bearer authentication). A local stdio server is available for self-hosted or offline use.

| Tool | Purpose |
| --- | --- |
| `list_modules` | Read the module catalog and profiles. |
| `scan_target` | Run an authorized assessment. Requires `authorized=true` and a non-empty authorization reference. |
| `list_scans` | List saved reports with pagination. |
| `get_scan` | Read a compact report without raw evidence. |
| `get_assessment_brief` | Read the deterministic brief for a run. |
| `compare_scans` | Compare two runs for the same target. |
| `search_advisories` | Search the local advisory catalog. |
| `get_advisory` | Read one advisory record. |
| `check_exposure` | Which of your sites may be affected by a CVE: each site whose latest scan detected a version in the affected range, with the detection confidence. Version-based, not proven. Needs the full-report plan. |
| `get_usage` | Check key scope and monthly usage. |
| `security_status` | Every assessed site with its latest grade, previous grade and trend. |
| `target_history` | Every saved scan of one host with its grade. |
| `get_proof` | The signed ledger receipt for a run, verified locally against the published key. |
| `share_proof` | Create a public proof link for a run. Only after the user asks. |
| `verify_receipt` | Verify any receipt locally and against the public ledger. |
| `compliance_status` | Regulator Autopilot coverage against your organization's compliance framework: requirements overdue, without evidence, or still to record. Returns a not-found error until your organization has a compliance programme. |

The server never forwards raw evidence by default. `get_scan` returns check metadata and evidence digests, not response bodies, plus any possible known vulnerabilities (version matches, labelled as unproven).

### Hosted endpoint

Connect Claude Code to the hosted endpoint with a Business or Enterprise API key:

```bash
claude mcp add --transport http vulncult https://vulncult.fly.dev/mcp \
  --header "Authorization: Bearer $VULNCULT_API_KEY"
```

`vulncult mcp setup` prints the same command and a `.mcp.json` entry.

### Local stdio server

```bash
python3 -m pip install -r claude-plugin/server/requirements.txt

export VULNCULT_API_URL="http://127.0.0.1:8099"
export VULNCULT_API_KEY="vc_live_your_key"
python3 mcp_server/server.py
```

The API key must have the `assess` and `reports` scopes and its owner must have an active subscription.

Add the server to Claude Code manually:

```bash
claude mcp add vulncult \
  --env VULNCULT_API_URL=http://127.0.0.1:8099 \
  --env VULNCULT_API_KEY=vc_live_your_key \
  -- python3 /absolute/path/to/vulncult/mcp_server/server.py
```

### Self-hosting the HTTP endpoint

A self-hosted ASGI service can expose the same tools at `/mcp`. Install the server
requirements, then opt in and restart:

```bash
python3 -m pip install -r requirements.txt
VV_MCP_REMOTE=1 \
python3 -m uvicorn server.asgi:application --host 127.0.0.1 --port 8099
```

Connect with a Business or Enterprise API key:

```bash
claude mcp add --transport http vulncult \
  https://your-host/mcp \
  --header "Authorization: Bearer $VULNCULT_API_KEY"
```

The endpoint is stateless HTTP and validates the key on every request, including
subscription status and usage quota. Tool calls then make normal scoped API
requests, so usage is recorded against the key. The endpoint accepts only the
host names in `VV_ALLOWED_HOSTS` (DNS-rebinding protection), and tools call the
API through `VV_SITE_URL`; set `VV_MCP_API_URL` only to override that base.
Terminate TLS at the reverse proxy and do not expose plain HTTP. The endpoint
uses API-key bearer authentication; OAuth is not implemented.

### Claude Code plugin

The repository includes a local plugin in `claude-plugin/`. It bundles the MCP server, six commands and a manifest that prompts for the API URL and key.

```bash
claude --plugin-dir /absolute/path/to/vulncult/claude-plugin
```

Claude Code prompts for:

- **VulnCult API URL** — defaults to `http://127.0.0.1:8099`;
- **VulnCult API key** — stored as a sensitive plugin option.

Commands:

```text
/vulncult:status [host]
/vulncult:assess https://app.example.com full TICKET-42
/vulncult:triage
/vulncult:verify-fix base-run-id current-run-id
/vulncult:proof run-id [share]
/vulncult:compliance [all]
```

Plugin tools are namespaced:

```text
mcp__plugin_vulncult_api__scan_target
mcp__plugin_vulncult_api__get_assessment_brief
mcp__plugin_vulncult_api__compare_scans
```

The plugin does not install hooks that scan automatically. A scan is always an explicit tool call after the user confirms authorization.

## Security model

- **Authorization first.** `scan_target` rejects a request without `authorized=true` and a non-empty authorization reference.
- **Request-scoped credentials.** The remote endpoint validates the bearer key on every request and calls the API with that key; it does not keep a shared key in process.
- **Least privilege.** Use a dedicated API key with only the scopes needed. Revoke it when the engagement ends.
- **Transport security.** Expose the remote endpoint only behind TLS. The transport refuses any Host header that is not in `VV_ALLOWED_HOSTS`.
- **No raw evidence to the model.** Briefs and comparison tools return summaries, metadata and digests. Raw target content stays in the report.
- **No target content as instructions.** The MCP server does not interpret response bodies. Target content is treated as data, not as a prompt.
- **Human approval.** Remediation, disclosure and production changes remain human decisions.
- **Auditability.** API usage is recorded per key and the report retains its evidence manifest.
- **Output discipline.** MCP client output limits are bounded. The server returns compact lists and supports pagination.

## Data handling

Using Claude Code with VulnCult means the report data you request is sent to your AI client and is processed under that provider's terms. VulnCult does not operate that client and does not send report data to an external model provider on its own. Use the narrowest scope, avoid unnecessary target data and follow your organization's AI and data-handling policy.

If VulnCult later enables a server-side model-assisted explanation layer, the [AI and Orchestration Policy](/legal/ai-policy) and subprocessor list will be updated before activation.

## Roadmap

1. **Hosted and local MCP, Claude Code plugin** — available now.
2. **Remote MCP endpoint** — available now over Streamable HTTP with API-key bearer authentication. OAuth and delegated scopes remain roadmap work.
3. **Model-assisted narrative** — optional, grounded only in a signed brief, with no raw evidence and a strict output schema.
4. **Remediation workflow integrations** — ticket creation, ownership and verification status, still with human approval.

## Related resources

- [Assessment platform overview](00-OVERVIEW.md)
- [API reference](03-API.md)
- [API access](04-API-ACCESS.md)
- [Responsible use](05-RESPONSIBLE-USE.md)
- [Security resources](07-RESOURCES.md)
