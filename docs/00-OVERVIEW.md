# Platform overview

VulnCult is a hosted vulnerability assessment platform for web applications and infrastructure. It runs a bounded set of checks, records evidence behind each result, and produces a portable report with remediation guidance.

## What VulnCult does

- **Assesses the external surface.** 43 modules across web policy, transport, exposure, edge, email, runtime, network, active testing, AI-generated-code risks and known vulnerabilities, from security headers, cookies, CORS and CSP to TLS, sensitive files, API discovery, email authentication, port and service detection and CVE matching. See the [module reference](02-MODULES.md).
- **Requires authorization.** Every assessment includes an explicit authorization attestation. Targets must resolve inside the approved scope before a request is sent.
- **Records evidence.** Each result describes what was observed, confidence level, recommended action, and limits of the conclusion.
- **Produces portable reports.** JSON output for ticketing, audit trails, and automation.
- **Ranks next actions.** Deterministic orchestration groups findings by priority, identifies coverage gaps, and includes an evidence manifest.
- **Documented API.** Create an account, generate an API key, and run assessments from your own systems. See [API access](04-API-ACCESS.md) and [API reference](03-API.md). The `vulncult` command-line tool uses the same API; see the [CLI reference](09-CLI.md).
- **Deterministic briefs and change reviews.** Compact briefs restate recorded evidence; comparisons show resolved, new, and regressed checks between runs. See [AI and MCP integration](06-AI-AND-MCP.md).
- **Claude Code via MCP.** A hosted MCP endpoint at `https://vulncult.fly.dev/mcp`, plus a local stdio server and Claude Code plugin, expose scoped assessment tools without sending raw target evidence to the model.

## How an assessment works

1. **Authorize the target.** Confirm ownership or written permission to assess.
2. **Choose target and profile.** Use the web console or API. Profiles select a coherent set of modules.
3. **Run bounded checks.** Passive by default: limited observational requests. Active checks and safe proof-of-concept templates run only in the `active` and `comprehensive` profiles, after the authorization attestation, and never change or extract data.
4. **Review evidence.** Report separates failures, warnings, informational results, and incomplete checks.
5. **Remediate and re-assess.** Apply the recommendation, then re-run to verify.

## Results and limits

A clean report means checked conditions were not observed. It does not prove a system is free of vulnerabilities. Runtime configuration, application logic, authentication flows, and vulnerabilities outside the module catalog require separate review.

## Reports and data

Reports contain target URLs, response evidence, and version information. Treat report links as sensitive operational data. Browser history stores a small assessment index locally so you can return to recent reports without an account.

## Accounts and API access

The web console works without an account for ad-hoc assessments and report preview. An account saves reports and manages billing; Business adds full evidence, PDF/JSON exports, usage tracking, and API keys. See [API access](04-API-ACCESS.md).

## AI and agent integrations

AI is used for decision support, not scope decisions or autonomous exploitation. The scanner and orchestrator remain deterministic. The MCP server exposes the API as tools for an authorized operator. Briefs and change reviews are generated only from recorded checks, coverage, and evidence digests. A human must review findings before remediation or disclosure. See [AI and MCP integration](06-AI-AND-MCP.md) and the [AI and Orchestration Policy](/legal/ai-policy).

## Responsible use

VulnCult is for authorized testing only. Read [Responsible use](05-RESPONSIBLE-USE.md) and the [Acceptable Use Policy](/legal/acceptable-use) before assessing a target.
