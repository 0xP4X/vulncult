# Verification method

VulnCult is built around evidence. Every check records what it observed, confidence level, and what the result does not prove.

## Evidence model

| Status | Meaning |
| --- | --- |
| `pass` | The checked condition was not observed. |
| `info` | Context collected; no failure implied. |
| `warn` | Weakness or risky configuration observed. |
| `fail` | Clear exposure matching the check observed. |
| `confirmed` | Controlled validation produced direct evidence. |
| `unknown` | Check could not complete (target unreachable or unexpected response). |

Each result includes severity, summary, observed evidence, recommendation, and duration. The report preserves the evidence supporting the status.

Authentication gates, WAF challenges, rate-limit responses, and gateway errors are treated as inconclusive. Content checks are skipped rather than reported as missing protections or exposures.

## Profiles

Profiles group checks by assessment goal:

| Profile | Focus |
| --- | --- |
| `full` | Every module (43). |
| `free` | Headers and cookies only; one limited scan per 24 hours. |
| `web` | Web policy (21 modules): headers, cookies, CORS, methods, disclosure, CSP, clickjacking, SRI, JavaScript dependencies, discovery and known vulnerabilities. |
| `transport` | TLS, HSTS preload, redirects. |
| `exposure` | Sensitive files, security.txt, robots, API discovery, information leakage, mixed content. |
| `email` | SPF, DKIM, DMARC. |
| `edge` | CDN and WAF detection. |
| `infrastructure` | TLS, methods, disclosure, sensitive files, CDN/WAF, known vulnerabilities. |
| `php` | PHP runtime and PHP2Shell exposure. |
| `network` | Port scan, service detection, OS fingerprint, DNS enumeration. |
| `ai_code` | Nine checks for risks common in AI-generated front-end code (exposed secrets, JWT, prototype pollution and more). |
| `active` | Active exploit verification, web injection probes, port scan, service detection. |
| `comprehensive` | Every module. |

Individual modules can be selected through the API.

## Confidence and caveats

A remote assessment sees only what the target exposes to the request: unauthenticated by default, or with the session cookies, headers or credentials you supply. It cannot prove absence of a vulnerability, inspect server internals, or understand application-specific authorization rules. Version correlation identifies a potentially affected runtime; it does not by itself prove exploitability.

The report records caveats next to the result. A `pass` means the condition was not observed at assessment time. It is not a guarantee.

## Grade

Each graded report carries an A–F grade and a 0–100 score (method `vulncult-posture/v3`). Proven exposures drive the grade; hardening gaps can lower it only by a capped amount; unproven exposures alone cannot pull a site below C; known-vulnerability version matches never change the grade. A scan that could not see enough, for example because content checks were blocked, is not graded.

## Deterministic orchestration

The report includes a deterministic plan grouping next actions by priority, listing coverage gaps, and recording an evidence manifest. The plan is generated from observed results. No generative model invents findings or changes a status.

## Re-assessment

Run the same profile after remediation and compare evidence with the original report. Keep the original for the audit trail. Treat target or dependency changes as reasons to re-assess.
