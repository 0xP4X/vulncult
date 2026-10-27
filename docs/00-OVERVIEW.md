# Platform overview

VulnCult is a hosted vulnerability assessment platform for web applications and supporting infrastructure. It runs a bounded set of checks, records the evidence behind each result, and produces a portable report with remediation guidance.

## What VulnCult does

- **Assesses the external surface.** Nine modules cover security headers, cookie policy, CORS, HTTP methods, server disclosure, directory listing, TLS, sensitive-file exposure and the PHP2Shell runtime issue.
- **Requires authorization.** Every assessment includes an explicit authorization attestation. Targets must resolve inside the service's approved assessment scope before a request is sent.
- **Records evidence.** Each result describes what was observed, how confident the check is, the recommended action and the limits of the conclusion.
- **Produces portable reports.** Reports are available as JSON for ticketing, audit trails and downstream automation.
- **Ranks the next actions.** A deterministic orchestration plan groups findings by priority, identifies coverage gaps and includes an evidence manifest.
- **Supports a documented API.** Create an account, generate an API key and run assessments from your own systems. See [API access](04-API-ACCESS.md) and the [API reference](03-API.md).
- **Produces deterministic briefs and change reviews.** A compact brief restates recorded evidence, and a comparison shows resolved, new and regressed checks between two runs. See [AI and MCP integration](06-AI-AND-MCP.md).
- **Connects to Claude Code through MCP.** The included stdio server, local plugin and opt-in Streamable HTTP endpoint expose scoped assessment and reporting tools without sending raw target evidence to the model.

## How an assessment works

1. **Authorize the target.** Confirm that you own the system or have written permission to assess it.
2. **Choose a target and profile.** Use the web console or the API. Profiles select a coherent set of modules.
3. **Run the bounded checks.** The service sends a limited number of observational requests. It does not modify the target or deliver exploit payloads.
4. **Review the evidence.** The report separates failures, warnings, informational results and checks that could not be completed.
5. **Remediate and re-assess.** Apply the recommendation, then run the assessment again to verify the change.

## Results and limits

A clean report means the checked conditions were not observed during the assessment. It does not prove that a system is free of vulnerabilities. Runtime configuration, application logic, authentication flows and vulnerabilities outside the module catalog require separate review.

## Reports and data

Reports contain target URLs, response evidence and version information. Treat report links as sensitive operational data and share them only with people who need the findings. The browser history feature stores a small assessment index on your device so you can return to recent reports without an account.

## Accounts and API access

The web console can be used without an account for ad-hoc assessments and a report preview. An account saves reports and manages billing; Business adds full evidence, PDF/JSON exports, usage tracking and API keys. See [API access](04-API-ACCESS.md) to get started.

## AI and agent integrations

AI is used for decision support, not for scope decisions or autonomous exploitation. The scanner and orchestrator remain deterministic. The MCP server exposes the API as tools for an authorized operator, and the assessment brief and change review are generated only from recorded checks, coverage and evidence digests. A human must review findings before remediation or disclosure. See [AI and MCP integration](06-AI-AND-MCP.md) and the [AI and Orchestration Policy](/legal/ai-policy).

## Responsible use

VulnCult is for authorized testing only. Read [Responsible use](05-RESPONSIBLE-USE.md) and the [Acceptable Use Policy](/legal/acceptable-use) before assessing a target.
